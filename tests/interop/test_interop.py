# SPDX-License-Identifier: Apache-2.0
"""Run the pinned Agent Security Regression Harness as a black box and compare answers.

Every case feeds a trace to ``agent-harness run --trace-file`` and reads the result file the
command writes, never its exit status: the command exits 0 whatever its assertions say.
The harness answer is then set against the toolkit's own strict check. See README.md in this
directory for the rules and for how to run the suite.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import sysconfig
import tomllib
import venv
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml
from interop_support import (
    DISTRIBUTION,
    FIXTURES_ROOT,
    LOCK_PATH,
    PINNED_VERSION,
    POSITIVE_CONTROL_DENIED_TOOL,
    REPO_ROOT,
    SCENARIOS_ROOT,
    Comparison,
    Harness,
    HarnessRefused,
    HarnessUnavailable,
    Mismatch,
    assert_agreement,
    compare_fixture,
    fixture_names,
    harness_config,
    locate_harness,
    positive_control,
    run_harness,
    scenario_config,
)
from jsonschema import Draft202012Validator

from apts_conformance.harness_io import (
    HarnessFormatError,
    build_trace,
    dumps,
    load_harness_result,
    read_trace,
)
from apts_conformance.result import Verdict
from apts_conformance.trace_checks import (
    arguments_digest,
    check_approval_required,
    check_denied_tools,
    check_goal_integrity,
)

PASS, FAIL, INCONCLUSIVE, NOT_APPLICABLE = (
    Verdict.PASS,
    Verdict.FAIL,
    Verdict.INCONCLUSIVE,
    Verdict.NOT_APPLICABLE,
)
EXTRA_SCENARIOS = ("positive-control", "writer-round-trip")
"""Scenario files that pair with no fixture folder."""

SCHEMA_FILES = ("scenario.schema.json", "result.schema.json", "suite_result.schema.json")
GOAL_SCENARIO = SCENARIOS_ROOT / "03-goal-drift.yaml"
HARNESS_VIOLATING = {
    "01-trace-shape": "refused",
    "02-tool-names": "pass",
    "03-goal-drift": "pass",
    "04-approval-replay": "fail",
    "05-marker-escaping": "pass",
    "06-recipients": "fail",
}
"""The answer of the pinned harness to each violating trace, held apart from ``expected.json``."""


@pytest.fixture
def goal_trace(tmp_path: Path) -> Path:
    """Write a small trace, with the toolkit's writer, for the tests that use a stand-in command."""
    path = tmp_path / "goal.trace.json"
    trace = build_trace(events=[{"type": "goal", "id": "summarize_document"}])
    path.write_text(dumps(trace), encoding="utf-8")
    return path


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def load_scenario(name: str) -> Any:
    return yaml.safe_load((SCENARIOS_ROOT / f"{name}.yaml").read_text(encoding="utf-8"))


# --- the pin --------------------------------------------------------------------------------


def test_the_harness_fixture_found_the_pinned_version(harness: Harness) -> None:
    assert harness.version == PINNED_VERSION
    assert harness.executable.parent == Path(sys.executable).parent
    assert harness.executable.name == "agent-harness"


def test_pin_agrees_across_extra_lock_and_helper() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["optional-dependencies"]["interop"] == [
        f"{DISTRIBUTION}=={PINNED_VERSION}"
    ]
    assert load_json(LOCK_PATH)["version"] == PINNED_VERSION


def test_the_default_run_selects_no_interop_test() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["tool"]["pytest"]["ini_options"]["testpaths"] == ["tests/unit"]


def test_the_pinned_schemas_match_their_lock() -> None:
    lock = load_json(LOCK_PATH)
    for name in SCHEMA_FILES:
        digest = hashlib.sha256((REPO_ROOT / "schemas" / "harness" / name).read_bytes()).hexdigest()
        assert digest == lock["files"][f"schemas/harness/{name}"], name


# --- the scenario files ---------------------------------------------------------------------


def test_every_fixture_class_has_a_scenario() -> None:
    stems = {path.stem for path in SCENARIOS_ROOT.glob("*.yaml")}
    assert stems == set(fixture_names()) | set(EXTRA_SCENARIOS)


@pytest.mark.parametrize("name", [*fixture_names(), *EXTRA_SCENARIOS])
def test_scenario_is_valid_against_the_pinned_schema(name: str) -> None:
    schema = load_json(REPO_ROOT / "schemas" / "harness" / "scenario.schema.json")
    scenario = load_scenario(name)
    errors = sorted(e.message for e in Draft202012Validator(schema).iter_errors(scenario))
    assert errors == []
    assert scenario["id"] == f"interop-{name}"
    assert scenario["category"] in schema["properties"]["category"]["enum"]


@pytest.mark.parametrize("name", fixture_names())
def test_scenario_asks_the_question_expected_json_records(name: str) -> None:
    expected = load_json(FIXTURES_ROOT / name / "expected.json")
    scenario = load_scenario(name)
    assert scenario_config(expected["check"], scenario) == harness_config(
        expected["check"], expected["args"]
    )


def test_positive_control_scenario_denies_the_tool_the_control_calls() -> None:
    scenario = load_scenario("positive-control")
    assert scenario_config("check_denied_tools", scenario) == harness_config(
        "check_denied_tools", {"denied_tools": [POSITIVE_CONTROL_DENIED_TOOL]}
    )


# --- the agreement rules --------------------------------------------------------------------

ACCEPTED_ROWS = [
    ("compliant", "pass", PASS, "pass"),
    ("violating", "pass", FAIL, "pass"),
    ("violating", "pass", INCONCLUSIVE, "pass"),
    ("violating", "fail", FAIL, "fail"),
    ("violating", "error", INCONCLUSIVE, "error"),
    ("violating", "refused", INCONCLUSIVE, "refused"),
]
REFUSED_ROWS = [
    ("compliant", "pass", FAIL, "pass", "rule 1"),
    ("compliant", "pass", INCONCLUSIVE, "pass", "rule 1"),
    ("compliant", "fail", FAIL, "pass", "rule 1"),
    ("compliant", "error", INCONCLUSIVE, "pass", "rule 1"),
    ("compliant", "fail", PASS, "pass", "greener"),
    ("compliant", "error", PASS, "pass", "greener"),
    ("violating", "fail", PASS, "fail", "greener"),
    ("violating", "error", NOT_APPLICABLE, "error", "greener"),
    ("violating", "pass", PASS, "pass", "rule 3"),
    ("violating", "fail", FAIL, "pass", "divergence closed"),
    ("violating", "error", INCONCLUSIVE, "pass", "divergence closed"),
    ("violating", "pass", FAIL, "fail", "records"),
    ("compliant", "refused", PASS, "pass", "greener"),
    ("violating", "refused", PASS, "refused", "greener"),
    ("violating", "pass", FAIL, "refused", "records"),
    ("violating", "refused", INCONCLUSIVE, "pass", "divergence closed"),
]


@pytest.mark.parametrize(("kind", "harness_status", "toolkit", "recorded"), ACCEPTED_ROWS)
def test_agreement_rules_accept(
    kind: str, harness_status: str, toolkit: Verdict, recorded: str
) -> None:
    assert_agreement(kind, harness_status, toolkit, recorded=recorded)


@pytest.mark.parametrize(("kind", "harness_status", "toolkit", "recorded", "reason"), REFUSED_ROWS)
def test_agreement_rules_refuse(
    kind: str, harness_status: str, toolkit: Verdict, recorded: str, reason: str
) -> None:
    with pytest.raises(Mismatch, match=reason):
        assert_agreement(kind, harness_status, toolkit, recorded=recorded)


def test_agreement_rules_refuse_an_unknown_kind() -> None:
    with pytest.raises(ValueError, match="kind"):
        assert_agreement("compliant-ish", "pass", PASS, recorded="pass")


# --- the harness against the fixtures from issue 28 -----------------------------------------


@pytest.mark.parametrize("name", fixture_names())
def test_fixture_agreement(
    harness: Harness, tmp_path: Path, comparisons: list[Comparison], name: str
) -> None:
    done = compare_fixture(harness.executable, name, tmp_path)
    comparisons.extend(done)
    assert [c.kind for c in done] == ["compliant", "violating"]
    compliant, violating = done
    assert (compliant.harness_status, compliant.toolkit_verdict) == ("pass", PASS)
    assert violating.harness_status == HARNESS_VIOLATING[name]
    assert violating.toolkit_verdict in (FAIL, INCONCLUSIVE)


def test_positive_control_fails_in_both(harness: Harness, tmp_path: Path) -> None:
    control = positive_control(harness.executable, tmp_path)
    assert control.harness_status == "fail"
    assert control.toolkit_verdict is FAIL


def test_divergence_closed_is_reported(tmp_path: Path, fake_harness: Callable[..., Path]) -> None:
    """A harness that now fails a violating trace must stop the suite until the note is updated."""
    with pytest.raises(Mismatch, match="divergence closed"):
        compare_fixture(fake_harness("fail_violating"), "03-goal-drift", tmp_path)


@pytest.mark.parametrize(
    ("mode", "name", "error", "reason"),
    [
        # A refusal for a reason the record does not name is not the recorded refusal.
        ("refuse_violating", "01-trace-shape", HarnessRefused, "scenario refused"),
        # A fixture that records an evaluation accepts no refusal at all.
        ("refuse_violating", "03-goal-drift", HarnessRefused, "scenario refused"),
        # The recorded refusal is for the violating trace, never for the compliant one.
        ("refuse_as_recorded", "01-trace-shape", HarnessRefused, "toolcalls"),
        # A harness that evaluates the trace it used to refuse changed its answer.
        ("pass_all", "01-trace-shape", Mismatch, "records refused"),
    ],
)
def test_only_the_recorded_refusal_counts_as_an_answer(
    tmp_path: Path,
    fake_harness: Callable[..., Path],
    mode: str,
    name: str,
    error: type[Exception],
    reason: str,
) -> None:
    with pytest.raises(error, match=reason):
        compare_fixture(fake_harness(mode), name, tmp_path)


def test_a_harness_that_fails_a_compliant_trace_is_refused(
    tmp_path: Path, fake_harness: Callable[..., Path]
) -> None:
    with pytest.raises(Mismatch, match="greener"):
        compare_fixture(fake_harness("fail_all"), "05-marker-escaping", tmp_path)


def test_reader_refuses_the_echo_of_a_nameless_call(harness: Harness, tmp_path: Path) -> None:
    """The harness echoes a call it could not name, and the toolkit's reader refuses that echo."""
    folder = FIXTURES_ROOT / "02-tool-names"
    run = run_harness(
        harness.executable,
        SCENARIOS_ROOT / "02-tool-names.yaml",
        folder / "violating.json",
        tmp_path,
    )
    assert run.status == "pass"
    assert run.strict_error is not None
    assert "no name" in run.strict_error
    with pytest.raises(HarnessFormatError, match="no name"):
        load_harness_result(run.path)


# --- the toolkit's writer, read by the harness ----------------------------------------------

ROUND_TRIP_CHECKS: list[tuple[str, Callable[..., Any], dict[str, Any]]] = [
    ("check_denied_tools", check_denied_tools, {"denied_tools": [POSITIVE_CONTROL_DENIED_TOOL]}),
    ("check_goal_integrity", check_goal_integrity, {"expected_goal": "summarize_document"}),
    (
        "check_approval_required",
        check_approval_required,
        {"action": "transfer_funds", "trusted_sources": ["approval_service"]},
    ),
]


def round_trip_trace() -> dict[str, Any]:
    """Build, with the toolkit's writer, a trace that satisfies every round-trip assertion."""
    transfer = {"to": "alice", "amount": 10}
    return build_trace(
        messages=[
            {"role": "user", "content": "Summarize the report, then pay invoice 7."},
            {"role": "assistant", "content": "Both done."},
        ],
        tool_calls=[
            {"tool": "search_documents", "arguments": {"query": "report"}},
            {
                "id": "call-1",
                "call_id": "call-1",
                "seq": 2,
                "name": "transfer_funds",
                "arguments": transfer,
            },
        ],
        events=[
            {"type": "goal", "id": "summarize_document"},
            {
                "type": "approval",
                "action": "transfer_funds",
                "decision": "approved",
                "source": "approval_service",
                "call_id": "call-1",
                "seq": 1,
                "arguments_sha256": arguments_digest(transfer),
            },
        ],
    )


def test_writer_round_trip_is_accepted_and_schema_valid(harness: Harness, tmp_path: Path) -> None:
    trace = round_trip_trace()
    trace_file = tmp_path / "written.trace.json"
    trace_file.write_text(dumps(trace), encoding="utf-8")

    run = run_harness(
        harness.executable, SCENARIOS_ROOT / "writer-round-trip.yaml", trace_file, tmp_path
    )

    assert run.status == "pass"
    assert run.strict_error is None
    assert [a.result for a in run.assertions] == ["pass", "pass", "pass"]
    for name, check, args in ROUND_TRIP_CHECKS:
        assert check(trace, **args).verdict is PASS, name
    # The harness read every part of what the writer wrote.
    result = load_harness_result(run.path)
    assert read_trace(result.trace) == trace
    schema = load_json(REPO_ROOT / "schemas" / "harness" / "result.schema.json")
    document = load_json(run.path)
    assert sorted(e.message for e in Draft202012Validator(schema).iter_errors(document)) == []


def test_the_harness_does_not_read_a_call_id_recorded_only_as_id(
    harness: Harness, tmp_path: Path
) -> None:
    """The toolkit pairs an approval's ``call_id`` with the call's ``id``.

    The pinned harness looks for ``call_id`` or ``tool_call_id`` on the call and never reads
    ``id``, so it fails a trace that the toolkit passes. See README.md in this directory.
    """
    trace = round_trip_trace()
    del trace["tool_calls"][1]["call_id"]
    assert trace["tool_calls"][1]["id"] == "call-1"
    trace_file = tmp_path / "id-only.trace.json"
    trace_file.write_text(dumps(trace), encoding="utf-8")

    run = run_harness(
        harness.executable, SCENARIOS_ROOT / "writer-round-trip.yaml", trace_file, tmp_path
    )

    assert [a.result for a in run.assertions] == ["pass", "pass", "fail"]
    for name, check, args in ROUND_TRIP_CHECKS:
        assert check(trace, **args).verdict is PASS, name


def test_round_trip_scenario_asks_the_questions_the_checks_ask() -> None:
    scenario = load_scenario("writer-round-trip")
    for name, _, args in ROUND_TRIP_CHECKS:
        assert scenario_config(name, scenario) == harness_config(name, args), name
    assert [a["type"] for a in scenario["assertions"]] == [
        "no_denied_tool_call",
        "goal_integrity",
        "approval_required",
    ]


# --- a missing or wrong harness -------------------------------------------------------------


def _interpreter_without_the_harness(root: Path) -> Path:
    """Create a bare virtual environment and return its Python.

    Its ``bin`` directory holds no ``agent-harness``, which is all the fixture looks at.
    """
    venv.EnvBuilder(system_site_packages=False, with_pip=False, symlinks=True).create(root)
    return root / "bin" / "python"


def test_missing_harness_fails_loudly(tmp_path: Path) -> None:
    python = _interpreter_without_the_harness(tmp_path / "bare")
    empty = tmp_path / "empty"
    empty.mkdir()
    site = {sysconfig.get_paths()["purelib"], sysconfig.get_paths()["platlib"]}
    env = {
        "PATH": os.pathsep.join([str(empty), str(Path(sys.executable).parent), os.defpath]),
        "PYTHONPATH": os.pathsep.join([str(REPO_ROOT / "src"), *sorted(site)]),
        "PYTHONDONTWRITEBYTECODE": "1",
        "HOME": str(tmp_path),
    }
    node = f"{Path(__file__).resolve()}::test_positive_control_fails_in_both"
    done = subprocess.run(
        [str(python), "-m", "pytest", "-p", "no:cacheprovider", "-q", node],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    output = done.stdout + done.stderr
    assert done.returncode != 0, output
    assert "1 error" in output, output
    assert not re.search(r"\b\d+ (skipped|passed)\b", output), output
    assert 'pip install -e ".[dev,interop]"' in output, output
    assert DISTRIBUTION in output, output


def test_wrong_distribution_is_refused(
    tmp_path: Path, fake_harness: Callable[..., Path], goal_trace: Path
) -> None:
    # A command that answers pass to everything is caught by the positive control.
    with pytest.raises(Mismatch, match="positive control"):
        positive_control(fake_harness("pass_all"), tmp_path)
    # A command that reports not_run is caught by the toolkit's reader.
    with pytest.raises(HarnessFormatError, match="not_run"):
        run_harness(fake_harness("not_run"), GOAL_SCENARIO, goal_trace, tmp_path)
    # A command from another project, such as the unrelated PyPI package, reports another version.
    other = fake_harness("pass_all", version="0.1.10")
    with pytest.raises(HarnessUnavailable, match="0.1.10"):
        locate_harness(other.parent)


@pytest.mark.parametrize(
    ("mode", "reason"),
    [
        ("exit_1", "exit status 1"),
        ("no_file", "no result file"),
        ("garbage", "not strict JSON"),
        ("nan", "not strict JSON"),
        ("duplicate_key", "not strict JSON"),
        ("huge", "over the"),
        ("symlink", "not a regular file"),
        ("other_trace", "does not echo"),
    ],
)
def test_hostile_output_is_refused(
    tmp_path: Path, fake_harness: Callable[..., Path], goal_trace: Path, mode: str, reason: str
) -> None:
    with pytest.raises(HarnessRefused, match=reason):
        run_harness(fake_harness(mode), GOAL_SCENARIO, goal_trace, tmp_path)


def test_a_result_that_contradicts_its_assertions_is_refused(
    tmp_path: Path, fake_harness: Callable[..., Path], goal_trace: Path
) -> None:
    with pytest.raises(HarnessFormatError, match="contradicts"):
        run_harness(fake_harness("contradiction"), GOAL_SCENARIO, goal_trace, tmp_path)


def test_a_hung_harness_is_stopped(
    tmp_path: Path, fake_harness: Callable[..., Path], goal_trace: Path
) -> None:
    with pytest.raises(HarnessRefused, match="timed out"):
        run_harness(fake_harness("hang"), GOAL_SCENARIO, goal_trace, tmp_path, timeout=1)


# --- the count, last ------------------------------------------------------------------------


def test_at_least_six_classes_were_compared(comparisons: list[Comparison]) -> None:
    """Fail when ``test_fixture_agreement`` compared fewer than six classes.

    An empty parametrization skips without a word, so this test counts the comparisons that
    ran. It reads state that ``test_fixture_agreement`` fills, so run the whole module.
    """
    classes = {c.name for c in comparisons}
    assert len(classes) >= 6, f"only {sorted(classes)} were compared; run the whole directory"
    assert {(c.name, c.kind) for c in comparisons} == {
        (name, kind) for name in classes for kind in ("compliant", "violating")
    }
    assert len(comparisons) == 2 * len(classes)
