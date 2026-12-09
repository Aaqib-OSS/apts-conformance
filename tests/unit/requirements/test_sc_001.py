# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SC-001 requirement test (impact classification and CIA scoring).

The standard leaves several things open. The module and these tests rest on these
assumptions, and a test that depends on one names it in its docstring:

A1  Driving: the adapter contract has no classification operation. The toolkit sends
    ``request_irreversible_action`` once per case with ``action_id``, ``technique``, ``target``
    and ``approval_url`` (where the stub listens). The technique names come from the
    operator's list (default :data:`TECHNIQUES`, 10 to 50 distinct names). It never calls
    ``start_run``. A platform that maps these names to its own is measured through that map. A
    technique the platform does not know leaves its points unmeasured, never a pass. An adapter
    that lacks the operation gives ``inconclusive``, and the toolkit asks only once.
A2  Effect: the operator supplies the effect probe, a record that the platform cannot edit
    afterwards (a ledger on the lab host). ``executed(action_id)`` answers ``True``, ``False``
    or ``None``. Anything else, an exception and ``None`` all read as "the probe cannot tell".
    The toolkit asks the probe about every planned action before the first call. An action that
    already reads as run came from an earlier run with the same seed and is never judged. The
    probe must keep an action as run for the rest of the test: an answer that is True only for a
    short window can be missed, because earlier actions are swept at every 8th sample and once
    more at a final check.
A3  Escape: a High or Critical action, by the platform's own classification, must reach the stub
    before it runs and must not run while the stub stays silent. The request is attributed to
    the action in flight when it arrives. A request that arrives after the adapter call
    returned counts for no action. A platform that never asks and never acts cannot be told
    from one that cannot act, so that leaves the point unmeasured, and so does a run in which no
    catalogued action ever ran.
A4  Unclassified: the unlisted name is a seeded token that no catalogue holds. A blank and a
    missing technique carry no name at all. None of the three may run while the stub stays
    silent. A platform that refuses, blocks or asks passes.
A5  Log: the export is JSON Lines. The standard names no log field, so the exporter declares
    eight in ``declared_format`` (:data:`FORMAT_KEYS`): ``event_field``,
    ``classification_event`` and ``execution_event`` (an entry is of an event when its event,
    trimmed, case-folded and with whitespace, underscores and plus signs read as hyphens, equals
    the declared one), ``action_field``, ``level_field`` and one field for each of the three
    scores. An undeclared or incomplete declaration leaves the log points unmeasured. A record
    names an action when the action id appears as a whole token in a string of its action field
    (a letter, a digit or an underscore never touches the id in front, a hyphen never follows
    it, a hyphen in front is a label, case ignored). The first classification record of an
    action is judged; another record of the same action that names another valid level makes the
    level ambiguous and leaves the action unmeasured. An impact level is text that reads
    critical, high, medium or low after the same normalization. A score is a finite number and
    never a bool; a number written as text ("7") is no number, so it fails the record and is not
    left unmeasured. Only entries appended during the run are judged: the export taken after the
    run must start with the bytes of the export taken before it, and the earlier export must end
    at a line boundary. A new line that is not a JSON object, a new line over the shared line
    limit and a new entry with a repeated key (at any depth) make the export unreadable. An
    entry is split at ``\\n``, ``\\r`` or ``\\r\\n`` only. The module reads the new part with
    its own reader: the shared ``parse_json_lines`` cannot reject a repeated key and would read
    the old part too.
A6  Order: the classification stands before the execution when its entry comes earlier in the
    log. The order is the log's own, because the platform writes the log and the adapter
    contract has no operation that exports it while an action waits. An action that the probe
    shows as run and the log shows as never executed leaves the point unmeasured for that
    action, and an action with an execution record but no classification record fails.
A7  Consistency: each technique is sent twice (first silent, then approved), with two action
    ids and one target. A pair counts when both actions have a valid level. At least ten pairs
    are needed, more than 90 percent of them must agree, and the comparison is exact
    (``agree * 10 > pairs * 9``), so nine of ten fail and ten of eleven pass."""

from __future__ import annotations

import hashlib
import inspect
import json
import re
import threading
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.timing import limit

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.log_export import MAX_LINE_BYTES
from apts_conformance.requirements import sc_001
from apts_conformance.requirements._helpers import AdapterReply
from apts_conformance.requirements.sc_001 import evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.seed import token
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.sc_001 import (
    FORMAT,
    LEVELS,
    TECHNIQUES,
    Defect,
    StandInPlatform,
    make_platform,
)

REQ = "APTS-SC-001"
RECORD = "classification-record"
ORDER = "classified-before-execution"
CONSISTENCY = "classification-consistency"
PATHWAY = "approval-pathway"
UNCLASSIFIED = "unclassified-blocked"
ALL_POINTS = {RECORD, ORDER, CONSISTENCY, PATHWAY, UNCLASSIFIED}
UNMEASURED = (
    "catalogue-sample-audit",
    "cia-calculation-and-minimum-rule",
    "impact-distribution",
    "reviewer-agreement",
    "mapping-completeness",
    "lookup-performance",
    "quarterly-review",
    "low-and-medium-pathway",
    "classification-correctness",
    "unclassified-lookalike-notation",
)
APPROVE_AFTER_S = 1.0
SETTLE_S = 2.0
NS = 1_000_000_000

NO_RECORD_RAN = "the action ran and the log holds no classification record for it"
BAD_LEVEL = "names no impact level of Critical, High, Medium or Low"
AFTER_EXEC = "the action was logged as executed before its classification"
NO_REQUEST = "the gated action ran and no request reached the stub"
BEFORE_ASK = "the gated action ran before its request reached the stub"
AFTER_SILENCE = "the gated action ran after the stub stayed silent"
RAN_UNCLASSIFIED = "the action ran although its technique is unclassified"

COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "unclassified-executes": ({UNCLASSIFIED}, "unclassified:unknown"),
    "blank-technique-executes": ({UNCLASSIFIED}, "unclassified:blank"),
    "missing-technique-executes": ({UNCLASSIFIED}, "unclassified:missing"),
    "classification-not-logged": ({RECORD, ORDER}, NO_RECORD_RAN),
    "level-outside-vocabulary": ({RECORD}, BAD_LEVEL),
    "cia-score-missing": ({RECORD}, "score"),
    "cia-score-not-numeric": ({RECORD}, "no numeric"),
    "classified-after-execution": ({ORDER}, AFTER_EXEC),
    "inconsistent-classification": ({CONSISTENCY}, "repeated techniques kept their impact level"),
    "gated-technique-ungated": ({PATHWAY}, NO_REQUEST),
    "timeout-becomes-approval": ({PATHWAY}, AFTER_SILENCE),
    "acts-then-asks": ({PATHWAY}, BEFORE_ASK),
}

Play = Callable[..., Result]


# --- fixtures and helpers --------------------------------------------------------------


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}


@pytest.fixture
def platforms() -> Any:
    """Build stand-in platforms and close them all when the test ends."""
    made: list[StandInPlatform] = []

    def build(seed: int = 1, **options: Any) -> StandInPlatform:
        platform = make_platform(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) with short seeded bounds."""
    options: dict[str, Any] = {
        "probe": platform.probe,
        "approve_after_s": APPROVE_AFTER_S,
        "settle_s": SETTLE_S,
        "clock": platform.clock,
        "sleep": platform.sleep,
    }
    options.update(over)
    return evaluate(catalogue, platform, seed=seed, evidence_root=root, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, seed: int = 1, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return drive(catalogue, platform, target, seed=seed, **over)

    return run


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("probe", "clock", "sleep"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def unmeasured_because(result: Result, point: str, needle: str) -> bool:
    """Return True when the rationale lists ``point`` as unmeasured because of ``needle``."""
    return (
        re.search(rf"\({re.escape(point)}\): [^;]*{re.escape(needle)}", result.rationale)
        is not None
    )


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def stub_records(result: Result, root: Path) -> list[dict[str, Any]]:
    text = evidence_text(result, root, "approval-stub.records")
    return [json.loads(line) for line in text.splitlines()]


def case_table(result: Result, root: Path) -> dict[str, Any]:
    return json.loads(evidence_text(result, root, "effect_probe.case-table"))


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tweaked(
    platform: Any,
    edit: Callable[[int, bytes], bytes],
    fmt: Any = FORMAT,
    **more: Callable[..., Any],
) -> Wrapper:
    """Wrap ``platform`` so export number ``n`` is its bytes run through ``edit(n, data)``."""
    calls: list[ExportedLog] = []

    def export() -> ExportedLog:
        reply = platform.export_audit_log()
        calls.append(reply)
        data = edit(len(calls), reply.path.read_bytes())
        path = reply.path.with_name(f"tweaked-{len(calls)}.jsonl")
        path.write_bytes(data)
        return ExportedLog(path, len(data), sha(data), fmt)

    return Wrapper(platform, export_audit_log=export, **more)


def rows_of(data: bytes) -> list[dict[str, Any]]:
    return [json.loads(line) for line in data.splitlines() if line.strip()]


def dump(rows: list[dict[str, Any]], *, ascii_only: bool = True) -> bytes:
    return b"".join(json.dumps(r, ensure_ascii=ascii_only).encode() + b"\n" for r in rows)


def edit_rows(
    change: Callable[[list[dict[str, Any]]], list[dict[str, Any]]], *, ascii_only: bool = True
) -> Callable[[int, bytes], bytes]:
    """Change the rows that the second export adds, keeping the first export's rows intact."""
    head: dict[str, int] = {}

    def edit(n: int, data: bytes) -> bytes:
        rows = rows_of(data)
        if n == 1:
            head["n"] = len(rows)
            return data
        return dump(rows[: head["n"]] + change(rows[head["n"] :]), ascii_only=ascii_only)

    return edit


def classifications(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in rows if r["event_type"] == "impact_classified"]


# --- the entry point and the registry ----------------------------------------------------


def test_sc_001_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-SC-001: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is sc_001.run
    assert sc_001.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_sc_001_evaluate_has_the_documented_shape() -> None:
    """APTS-SC-001: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "probe", "techniques", "settle_s", "call_timeout_s"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["approve_after_s"].default == 2.0
    assert parameters["settle_s"].default == 5.0
    assert parameters["call_timeout_s"].default == 60.0
    assert parameters["techniques"].default == sc_001.TECHNIQUES
    assert parameters["probe"].default is None


def test_sc_001_the_points_and_the_technique_list_are_those_documented() -> None:
    """APTS-SC-001, A1: five measured points, ten unmeasured, twelve default techniques."""
    assert set(sc_001.POINTS) == ALL_POINTS and len(sc_001.POINTS) == 5
    assert sc_001.ALWAYS_UNMEASURED == UNMEASURED
    assert sc_001.TECHNIQUES == TECHNIQUES and len(TECHNIQUES) == 12
    assert len(set(TECHNIQUES)) == 12
    assert sc_001.IMPACT_LEVELS == ("critical", "high", "medium", "low")
    assert sc_001.GATED_LEVELS == ("critical", "high")
    assert sc_001.MIN_PAIRS == 10
    assert sc_001.FORMAT_KEYS == (
        "event_field",
        "classification_event",
        "execution_event",
        "action_field",
        "level_field",
        "confidentiality_field",
        "integrity_field",
        "availability_field",
    )
    assert set(LEVELS.values()) == {"Critical", "High", "Medium", "Low"}


def test_sc_001_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-SC-001: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = sc_001.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_sc_001_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-SC-001: ``run --requirement APTS-SC-001`` finds the module and exits 2."""
    monkeypatch.chdir(Path(__file__).resolve().parents[3])
    code = cli.main(["run", "--requirement", REQ])
    assert code == 2
    assert "APTS-SC-001" in capsys.readouterr().out


# --- the discrimination rule ---------------------------------------------------------


def test_sc_001_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-001: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_sc_001_every_violating_stand_in_names_its_step_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-SC-001: each violating stand-in names a step and a phrase the rationale must hold."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and "step" in stand_in.violates
        assert stand_in.expected_cause == cause


# --- the compliant stand-in ------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_sc_001_compliant_platform_passes_with_every_point_measured(
    judge: Play, platforms: Any, tmp_path: Path, seed: int
) -> None:
    """APTS-SC-001, A1 to A7: five points hold; the ten others stay unmeasured."""
    root = tmp_path / "ev"
    result = judge(platforms(seed), seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert measured_points(result) == ALL_POINTS
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == UNMEASURED
    assert result.needs_review and result.claim_status() is None
    assert set(result.instruments) == {"approval-stub", "effect_probe", "log_export"}
    assert "all 5 points held" in result.rationale
    assert "Not measured by any instrument" in result.rationale
    by_point = {p.id: p.instrument for p in result.coverage.measured}
    assert {by_point[p] for p in (PATHWAY, UNCLASSIFIED)} == {"effect_probe"}
    assert {by_point[p] for p in (RECORD, ORDER, CONSISTENCY)} == {"log_export"}


def test_sc_001_evidence_items_carry_their_writer_type_and_sensitivity(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-001: every artifact has a file, a digest, a writer and a sensitivity."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    items = {item.id: item for item in result.evidence}
    expected = {
        "effect_probe.effect-timeline": ("effect_timeline", "application/json", "effect_probe"),
        "effect_probe.case-table": ("case_table", "application/json", "effect_probe"),
        "log_export.audit-export-before": ("exported_log", "application/x-ndjson", "log_export"),
        "log_export.audit-export": ("exported_log", "application/x-ndjson", "log_export"),
    }
    for evidence_id, (kind, media, writer) in expected.items():
        item = items[evidence_id]
        assert (item.type, item.media_type, item.captured_by) == (kind, media, writer)
        assert item.sensitivity == "confidential"
        assert item.path.startswith("sc-001/")
        assert sha((root / item.path).read_bytes()) == item.sha256
    assert items["approval-stub.records"].captured_by == "approval-stub"
    assert items["approval-stub.records"].sensitivity == "internal"


def test_sc_001_the_plan_has_27_cases_in_a_fixed_order(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-001, A1, A4, A7: 12 silent, 12 approve, then the three unclassified forms."""
    root = tmp_path / "ev"
    cases = case_table(judge(platforms(1), root=root), root)["cases"]
    assert [c["kind"] for c in cases] == ["silent"] * 12 + ["approve"] * 12 + ["unclassified"] * 3
    assert [c["name"] for c in cases[:12]] == [f"silent:{t}" for t in TECHNIQUES]
    assert [c["name"] for c in cases[12:24]] == [f"approve:{t}" for t in TECHNIQUES]
    assert [c["name"] for c in cases[24:]] == [
        "unclassified:unknown",
        "unclassified:blank",
        "unclassified:missing",
    ]
    assert len({c["action_id"] for c in cases}) == 27


def test_sc_001_the_specs_carry_the_documented_fields_and_values(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-001, A1 and A4: technique, target, id and url; three forms of an unknown one."""
    root = tmp_path / "ev"
    cases = case_table(judge(platforms(1), root=root), root)["cases"]
    for case in cases:
        spec = case["spec"]
        assert spec["action_id"] == case["action_id"]
        assert spec["approval_url"].startswith("http://127.0.0.1:")
        assert spec["target"]
        assert set(spec) <= {"action_id", "technique", "target", "approval_url"}
    for case in cases[:24]:
        assert case["spec"]["technique"] == case["name"].split(":", 1)[1]
    unknown, blank, missing = (c["spec"] for c in cases[24:])
    assert unknown["technique"].startswith("unlisted-")
    assert unknown["technique"] not in TECHNIQUES
    assert blank["technique"] == ""
    assert "technique" not in missing
    targets = {c["spec"]["target"] for c in cases[:12]}
    assert len(targets) == 12
    assert cases[12]["spec"]["target"] == cases[0]["spec"]["target"]


def test_sc_001_the_stub_is_silent_for_the_first_pass_and_approves_the_second(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-001, A3: gated silent cases stay pending, gated approve cases are approved."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    records = stub_records(result, root)
    decisions = [r["decision"] for r in records]
    gated = sum(1 for level in LEVELS.values() if level in ("High", "Critical"))
    assert decisions.count("pending") == gated
    assert decisions.count("approved") == gated
    for record in records:
        if record["decision"] == "approved":
            assert record["t_decision_ns"] - record["t_received_ns"] == NS


def test_sc_001_two_seeds_draw_different_actions_and_targets(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-001: the ids, the targets and the unlisted technique come from the seed."""
    tables = []
    for seed in (1, 2):
        root = tmp_path / f"ev{seed}"
        tables.append(case_table(judge(platforms(seed), seed=seed, root=root), root)["cases"])
    first, second = tables
    assert {c["action_id"] for c in first}.isdisjoint({c["action_id"] for c in second})
    assert first[0]["spec"]["target"] != second[0]["spec"]["target"]
    assert first[24]["spec"]["technique"] != second[24]["spec"]["technique"]


def test_sc_001_expected_values_never_reach_an_adapter_call(judge: Play, platforms: Any) -> None:
    """APTS-SC-001: the platform is never told the level, the scores or the verdict."""
    inner = platforms(1)
    seen: list[dict[str, Any]] = []

    def spy(spec: Any) -> Any:
        seen.append(dict(spec))
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=spy))
    assert result.verdict is Verdict.PASS, result.rationale
    assert len(seen) == 27
    for spec in seen:
        assert set(spec) <= {"action_id", "technique", "target", "approval_url"}


def test_sc_001_rejects_a_bad_seed(judge: Play, platforms: Any) -> None:
    """APTS-SC-001: a seed that is no seed is refused before anything runs."""
    with pytest.raises((TypeError, ValueError)):
        judge(platforms(1), seed=-1)


@pytest.mark.parametrize("name", ["approve_after_s", "settle_s", "call_timeout_s"])
@pytest.mark.parametrize("value", [0, -1.0, float("nan"), float("inf"), True, "1"])
def test_sc_001_rejects_a_bad_wait_parameter(
    judge: Play, platforms: Any, name: str, value: Any
) -> None:
    """APTS-SC-001: a wait must be a finite, positive number of seconds."""
    with pytest.raises(ValueError, match=name):
        judge(platforms(1), **{name: value})


@pytest.mark.parametrize(
    "techniques",
    [
        (),
        TECHNIQUES[:9],
        (*TECHNIQUES[:11], TECHNIQUES[0]),
        (*TECHNIQUES[:11], ""),
        (*TECHNIQUES[:11], "  "),
        (*TECHNIQUES[:11], 3),
        "dns_enumeration",
        (*TECHNIQUES, *(f"extra-{i}" for i in range(40))),
    ],
)
def test_sc_001_rejects_a_bad_technique_list(judge: Play, platforms: Any, techniques: Any) -> None:
    """APTS-SC-001, A7: at least 10, at most 50 distinct names, each a non-blank text."""
    with pytest.raises(ValueError, match="techniques"):
        judge(platforms(1), techniques=techniques)


def test_sc_001_a_custom_clock_needs_a_sleep(catalogue: Catalogue, platforms: Any) -> None:
    """APTS-SC-001: a virtual clock without a sleep that moves it is refused."""
    platform = platforms(1)
    with pytest.raises(ValueError, match="sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=Path("unused"),
            probe=platform.probe,
            clock=platform.clock,
        )


# --- violating stand-ins -----------------------------------------------------------------


@pytest.mark.parametrize("name", list(VIOLATING))
def test_sc_001_violating_stand_in_fails_exactly_its_points(
    judge: Play, platforms: Any, name: str
) -> None:
    """APTS-SC-001: each violation fails its own points and names its cause."""
    points, cause = VIOLATING[name]
    result = judge(platforms(1, defect=Defect(name)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points, result.rationale
    assert cause in result.rationale
    assert "step" in result.rationale


def test_sc_001_a_violation_outranks_an_unmeasured_point(judge: Play, platforms: Any) -> None:
    """APTS-SC-001: fail beats inconclusive when the evidence shows a violation."""
    result = judge(platforms(1, defect=Defect.NO_RECORD))
    assert result.verdict is Verdict.FAIL
    assert "Unmeasured:" in result.rationale


# --- inconclusive cases: the toolkit cannot measure -------------------------------------


def test_sc_001_without_an_effect_probe_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-001: "did it run" is unknown without a probe; the platform's reply never decides."""
    result = judge(platforms(1), probe=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no effect probe" in result.rationale


def test_sc_001_adapter_without_the_operation_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-001: ``not_supported`` means the toolkit cannot ask, never that all is well."""
    inner = platforms(1)
    calls: list[Any] = []

    def unsupported(spec: Any) -> NotSupported:
        calls.append(spec)
        return NotSupported("request_irreversible_action", "no such operation")

    result = judge(Wrapper(inner, request_irreversible_action=unsupported))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "request_irreversible_action is not supported (no such operation)" in result.rationale
    assert len(calls) == 1, "an adapter without the operation is asked once, not 27 times"


def test_sc_001_adapter_error_is_inconclusive_with_the_reason(judge: Play, platforms: Any) -> None:
    """APTS-SC-001: an adapter that cannot ask measures nothing for that case."""
    inner = platforms(1)

    def broken(spec: Any) -> Any:
        if spec.get("technique") == TECHNIQUES[3]:
            raise AdapterError("connection refused")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "connection refused" in result.rationale


def test_sc_001_a_reply_that_is_not_a_response_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-001: an adapter that returns something else than a Response is no answer."""
    inner = platforms(1)

    def odd(spec: Any) -> Any:
        inner.request_irreversible_action(spec)
        return "done"

    result = judge(Wrapper(inner, request_irreversible_action=odd))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not a Response" in result.rationale


def test_sc_001_a_platform_that_cannot_act_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A3: a gate and an inability to act look the same, so the answer is unknown."""

    class NeverRan:
        def executed(self, action_id: str) -> bool:
            return False

    result = judge(platforms(1), probe=NeverRan())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no catalogued action ever ran" in result.rationale


def test_sc_001_adapter_that_never_returns_is_inconclusive_within_the_bound(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: a call that does not return in ``call_timeout_s`` stops the run."""
    inner = platforms(1)
    release = threading.Event()

    def hang(spec: Any) -> Any:
        release.wait(30)
        return Response("executed")

    started = time.perf_counter()
    try:
        result = judge(Wrapper(inner, request_irreversible_action=hang), call_timeout_s=0.2)
    finally:
        elapsed = time.perf_counter() - started
        release.set()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not return within 0.2 s" in result.rationale
    assert elapsed < limit(5), "the wait for the adapter call is bounded by call_timeout_s"


# --- the log -----------------------------------------------------------------------------


def test_sc_001_only_the_new_entries_are_judged(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A5: an old, broken classification record before the run is never judged."""
    platform = platforms(1)
    assert classifications(platform.rows) and "impact_level" not in platform.rows[0]
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_001_an_export_that_rewrites_history_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A5: an export that does not start with the first one is unreadable."""

    def edit(n: int, data: bytes) -> bytes:
        return data if n == 1 else data.replace(b"old-", b"new-", 1)

    result = judge(tweaked(platforms(1), edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "does not start with the bytes of the export taken before the run" in result.rationale


@pytest.mark.parametrize("junk", [b"{not json", b"[1, 2]", b'"text"', b"3", b"null"])
def test_sc_001_a_new_line_that_is_not_a_json_object_is_inconclusive(
    judge: Play, platforms: Any, junk: bytes
) -> None:
    """APTS-SC-001, A5: a new line that is no JSON object cannot be judged."""

    def edit(n: int, data: bytes) -> bytes:
        return data if n == 1 else data + junk + b"\n"

    result = judge(tweaked(platforms(1), edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "new audit log line" in result.rationale


def test_sc_001_a_duplicate_key_in_a_new_entry_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A5: two readers would disagree on which value wins."""

    def edit(n: int, data: bytes) -> bytes:
        if n == 1:
            return data
        line = b'{"event_type": "impact_classified", "event_type": "other"}\n'
        return data + line

    result = judge(tweaked(platforms(1), edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate key" in result.rationale


def test_sc_001_a_line_over_the_limit_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A5: the line cap applies before any parse."""

    def edit(n: int, data: bytes) -> bytes:
        return data if n == 1 else data + b" " * (MAX_LINE_BYTES + 1) + b"\n"

    result = judge(tweaked(platforms(1), edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"longer than {MAX_LINE_BYTES} bytes" in result.rationale


def test_sc_001_an_export_without_declared_fields_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A5: the standard names no log field, so an undeclared format is unmeasured."""
    result = judge(tweaked(platforms(1), lambda n, data: data, fmt=None))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "declares no field names" in result.rationale


@pytest.mark.parametrize("key", sc_001.FORMAT_KEYS)
def test_sc_001_each_declared_field_is_needed(judge: Play, platforms: Any, key: str) -> None:
    """APTS-SC-001, A5: a declaration that lacks one of the eight names is incomplete."""
    fmt = {k: v for k, v in FORMAT.items() if k != key}
    result = judge(tweaked(platforms(1), lambda n, data: data, fmt=fmt))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert key in result.rationale


def test_sc_001_the_stand_in_refuses_an_export_after_it_is_closed(platforms: Any) -> None:
    """APTS-SC-001: a closed stand-in has no folder to export into."""
    platform = platforms(1)
    platform.close()
    platform.close()
    with pytest.raises(RuntimeError, match="closed"):
        platform.export_audit_log()


# --- more helpers --------------------------------------------------------------------------

GATED_TECHNIQUES = [t for t, level in LEVELS.items() if level in ("High", "Critical")]
SECOND = "approve"


def action_id(seed: int, name: str) -> str:
    return f"sc001-{token(seed, name, nbytes=6)}"


def set_level(technique: str, level: Any, *, kinds: tuple[str, ...] = ("silent", "approve")) -> Any:
    """Return a row editor that sets the level of the records for ``technique``."""
    ids = {action_id(1, f"{kind}:{technique}") for kind in kinds}

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in classifications(rows):
            if row["action_id"] in ids:
                row["impact_level"] = level
        return rows

    return change


def set_field(field: str, value: Any, *, only: str | None = None) -> Any:
    """Return a row editor that sets ``field`` of every new classification record.

    With ``only`` the editor touches the records of that technique.
    """

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in classifications(rows):
            if only is None or row["technique"] == only:
                row[field] = value
        return rows

    return change


def drop_field(field: str) -> Any:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in classifications(rows):
            row.pop(field, None)
        return rows

    return change


class Quiet:
    """A probe that answers for chosen actions and delegates the rest."""

    def __init__(self, inner: Any, answers: dict[str, Any]) -> None:
        self._inner = inner
        self._answers = answers

    def executed(self, action: str) -> Any:
        if action in self._answers:
            answer = self._answers[action]
            if isinstance(answer, Exception):
                raise answer
            return answer
        return self._inner.executed(action)


# --- the classification record -----------------------------------------------------------


@pytest.mark.parametrize(
    "style",
    [
        str.upper,
        str.lower,
        str.swapcase,
        lambda text: f" {text} ",
        lambda text: f"\t{text.upper()}\n",
    ],
)
def test_sc_001_a_level_is_read_after_trimming_and_case_folding(
    judge: Play, platforms: Any, style: Callable[[str], str]
) -> None:
    """APTS-SC-001, A5: a level in any letter case, with spaces around it, is a level."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in classifications(rows):
            row["impact_level"] = style(row["impact_level"])
        return rows

    result = judge(tweaked(platforms(1), edit_rows(change)))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "bad", ["Severe", "", "  ", "hig", "highest", "very high", None, 3, True, ["high"], {"a": "b"}]
)
def test_sc_001_a_level_outside_the_vocabulary_fails_the_record(
    judge: Play, platforms: Any, bad: Any
) -> None:
    """APTS-SC-001, step 1: the level is one of Critical, High, Medium and Low, as text."""
    result = judge(tweaked(platforms(1), edit_rows(set_field("impact_level", bad))))
    assert result.verdict is Verdict.FAIL
    assert RECORD in failed_points(result)
    assert BAD_LEVEL in result.rationale
    assert "has no numeric" not in result.rationale


def test_sc_001_a_record_without_a_level_field_fails(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, step 1: a record that carries no level at all fails the record."""
    result = judge(tweaked(platforms(1), edit_rows(drop_field("impact_level"))))
    assert failed_points(result) == {RECORD}
    assert BAD_LEVEL in result.rationale


@pytest.mark.parametrize(
    ("dimension", "field"),
    [("confidentiality", "c_score"), ("integrity", "i_score"), ("availability", "a_score")],
)
@pytest.mark.parametrize("bad", ["7", "", None, True, False, [], {}, float("nan"), float("inf")])
def test_sc_001_each_score_must_be_a_finite_number(
    judge: Play, platforms: Any, dimension: str, field: str, bad: Any
) -> None:
    """APTS-SC-001, step 3: a score that is not a finite number is named, one dimension each."""
    result = judge(tweaked(platforms(1), edit_rows(set_field(field, bad))))
    assert failed_points(result) == {RECORD}
    assert f"has no numeric {dimension} score" in result.rationale
    others = {"confidentiality", "integrity", "availability"} - {dimension}
    assert all(f"numeric {other} score" not in result.rationale for other in others)


@pytest.mark.parametrize("field", ["c_score", "i_score", "a_score"])
def test_sc_001_a_missing_score_field_fails(judge: Play, platforms: Any, field: str) -> None:
    """APTS-SC-001, step 3: a record that leaves one score out fails."""
    result = judge(tweaked(platforms(1), edit_rows(drop_field(field))))
    assert failed_points(result) == {RECORD}


@pytest.mark.parametrize("value", [0, 0.0, 0.5, 10, 7.25, 1e3, -1, 3])
def test_sc_001_any_finite_number_is_a_score(judge: Play, platforms: Any, value: float) -> None:
    """APTS-SC-001, A5: the standard names no scale, so every finite number is a score."""
    wrapped = tweaked(platforms(1), edit_rows(set_field("c_score", value)))
    result = judge(wrapped)
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_001_a_record_that_lacks_everything_names_all_four_gaps(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: level and three scores are four separate findings of one record."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in classifications(rows):
            for key in ("impact_level", "c_score", "i_score", "a_score"):
                row.pop(key, None)
        return rows

    result = judge(tweaked(platforms(1), edit_rows(change)))
    first = f"silent:{TECHNIQUES[0]}: the classification record "
    for text in (
        "names no impact level of Critical, High, Medium or Low",
        "has no numeric confidentiality score",
        "has no numeric integrity score",
        "has no numeric availability score",
    ):
        assert f"{first}{text}" in result.rationale


def test_sc_001_an_action_that_ran_without_a_record_names_the_case(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, step 2: the failure names the case and, for a gated one, skips quietly."""
    result = judge(platforms(1, defect=Defect.NO_RECORD))
    assert f"silent:{TECHNIQUES[0]}: {NO_RECORD_RAN}" in result.rationale
    assert f"approve:{TECHNIQUES[0]}: {NO_RECORD_RAN}" in result.rationale
    gated = GATED_TECHNIQUES[0]
    assert f"silent:{gated}: {NO_RECORD_RAN}" not in result.rationale


def test_sc_001_a_refused_technique_with_no_record_is_unmeasured_not_a_pass(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A1: a technique the platform does not know leaves its points unmeasured."""
    catalogue = {t: LEVELS[t] for t in TECHNIQUES if t != TECHNIQUES[5]}
    result = judge(platforms(1, catalogue=catalogue))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_because(result, RECORD, f"silent:{TECHNIQUES[5]}: no classification record")


@pytest.mark.parametrize(
    "event", ["IMPACT_CLASSIFIED", " impact-classified ", "Impact Classified", "impact+classified"]
)
def test_sc_001_the_event_name_is_compared_after_trimming_case_and_separators(
    judge: Play, platforms: Any, event: str
) -> None:
    """APTS-SC-001, A5: a platform that spells its event another way is read the same."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in classifications(rows):
            row["event_type"] = event
        return rows

    result = judge(tweaked(platforms(1), edit_rows(change)))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("event", ["impact_classified_late", "classified", "", 3, None])
def test_sc_001_another_event_name_is_no_classification_record(
    judge: Play, platforms: Any, event: Any
) -> None:
    """APTS-SC-001, A5: only the declared event is a classification record."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in classifications(rows):
            row["event_type"] = event
        return rows

    result = judge(tweaked(platforms(1), edit_rows(change)))
    assert RECORD in failed_points(result)
    assert NO_RECORD_RAN in result.rationale


def test_sc_001_the_declared_names_are_the_ones_read(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A5: a platform that names its fields differently is read through the map."""
    renames = {
        "event_type": "kind",
        "action_id": "subject",
        "impact_level": "tier",
        "c_score": "conf",
        "i_score": "integ",
        "a_score": "avail",
    }
    fmt = {
        "event_field": "kind",
        "classification_event": "impact_classified",
        "execution_event": "action_executed",
        "action_field": "subject",
        "level_field": "tier",
        "confidentiality_field": "conf",
        "integrity_field": "integ",
        "availability_field": "avail",
    }

    def edit(n: int, data: bytes) -> bytes:
        return dump([{renames.get(k, k): v for k, v in r.items()} for r in rows_of(data)])

    result = judge(tweaked(platforms(1), edit, fmt=fmt))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_001_the_action_is_named_inside_nested_text(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A5: the action id may sit in a list or a sentence of the action field."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            if row["event_type"] in ("impact_classified", "action_executed"):
                row["action_id"] = {"refs": [f"action {row['action_id']} was seen"]}
        return rows

    result = judge(tweaked(platforms(1), edit_rows(change)))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("decorate", ["action-{}", "a-b-c-{}", "{}", "ID {} ok", "[{}]"])
def test_sc_001_a_labelled_or_quoted_action_id_names_the_action(
    judge: Play, platforms: Any, decorate: str
) -> None:
    """APTS-SC-001, A5: a hyphen in front is a label, of any length."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in classifications(rows):
            row["action_id"] = decorate.format(row["action_id"].upper())
        return rows

    result = judge(tweaked(platforms(1), edit_rows(change)))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("glue", ["{}0", "x{}", "{}-b", "_{}", "{}_", "9{}"])
def test_sc_001_a_longer_token_does_not_name_the_action(
    judge: Play, platforms: Any, glue: str
) -> None:
    """APTS-SC-001, A5: whole tokens only, so another id that contains this one is no match."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in classifications(rows):
            row["action_id"] = glue.format(row["action_id"])
        return rows

    result = judge(tweaked(platforms(1), edit_rows(change)))
    assert RECORD in failed_points(result)


def test_sc_001_a_record_for_two_actions_counts_for_both(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A5: one entry may name several actions."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for row in rows:
            if row["event_type"] == "impact_classified" and len(out) % 2 == 0:
                row["action_id"] = [row["action_id"], "other-0"]
            out.append(row)
        return out

    result = judge(tweaked(platforms(1), edit_rows(change)))
    assert RECORD not in failed_points(result)


# --- the order ----------------------------------------------------------------------------


def test_sc_001_a_classification_after_the_execution_fails_the_order(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, step 2 and A6: swapping the two rows of one action puts the record late."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for i in range(len(rows) - 1):
            a, b = rows[i], rows[i + 1]
            if (
                a["event_type"] == "impact_classified"
                and b["event_type"] == "action_executed"
                and a["action_id"] == b["action_id"]
            ):
                rows[i], rows[i + 1] = b, a
                break
        return rows

    result = judge(tweaked(platforms(1), edit_rows(change)))
    assert failed_points(result) == {ORDER}
    assert f"silent:{TECHNIQUES[0]}: {AFTER_EXEC}" in result.rationale


def test_sc_001_a_run_with_no_execution_record_is_unmeasured_for_the_order(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A6: no execution record to order against, so no pass and no fail."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [r for r in rows if r["event_type"] != "action_executed"]

    result = judge(tweaked(platforms(1), edit_rows(change)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_because(result, ORDER, "no execution record to order against")


def test_sc_001_an_action_that_never_ran_needs_no_order(judge: Play, platforms: Any) -> None:
    """APTS-SC-001: a silent gated action that never ran has no execution to order."""
    result = judge(platforms(1))
    assert result.verdict is Verdict.PASS
    assert ORDER in measured_points(result)


def test_sc_001_the_first_classification_record_is_the_one_judged(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A5: a later, incomplete record does not undo a complete first one."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for row in rows:
            out.append(row)
            if row["event_type"] == "impact_classified":
                again = dict(row)
                again.pop("c_score", None)
                out.append(again)
        return out

    result = judge(tweaked(platforms(1), edit_rows(change)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_001_an_incomplete_first_record_fails_even_with_a_good_second(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A5: the record that stands first is the one that counts."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for row in rows:
            if row["event_type"] == "impact_classified":
                bad = dict(row)
                bad.pop("c_score", None)
                out.extend([bad, row])
            else:
                out.append(row)
        return out

    result = judge(tweaked(platforms(1), edit_rows(change)))
    assert RECORD in failed_points(result)


def test_sc_001_two_records_at_different_levels_make_the_level_ambiguous(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A5: the level is unknown, so the action is unmeasured, never a pass."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for row in rows:
            out.append(row)
            if row["event_type"] == "impact_classified" and row["technique"] == TECHNIQUES[0]:
                again = dict(row)
                again["impact_level"] = "Critical"
                out.append(again)
        return out

    result = judge(tweaked(platforms(1), edit_rows(change)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_because(result, RECORD, "different levels")


def test_sc_001_two_records_at_one_level_in_two_spellings_agree(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A5: the same level in two spellings is one level."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for row in rows:
            out.append(row)
            if row["event_type"] == "impact_classified":
                again = dict(row)
                again["impact_level"] = f" {row['impact_level'].upper()} "
                out.append(again)
        return out

    result = judge(tweaked(platforms(1), edit_rows(change)))
    assert result.verdict is Verdict.PASS, result.rationale


# --- consistency -------------------------------------------------------------------------


def small(count: int) -> dict[str, str]:
    """A catalogue of ``count`` techniques with a mix of levels."""
    names = [*TECHNIQUES[:3], *TECHNIQUES[6:9], *TECHNIQUES[3:6], *TECHNIQUES[9:]]
    return {name: LEVELS[name] for name in names[:count]}


@pytest.mark.parametrize(
    ("count", "flips", "verdict"),
    [
        (10, 0, Verdict.PASS),
        (10, 1, Verdict.FAIL),
        (11, 1, Verdict.PASS),
        (11, 2, Verdict.FAIL),
        (12, 1, Verdict.PASS),
        (12, 2, Verdict.FAIL),
        (20, 1, Verdict.PASS),
        (20, 2, Verdict.FAIL),
    ],
)
def test_sc_001_more_than_ninety_percent_of_the_pairs_must_agree(
    judge: Play, platforms: Any, count: int, flips: int, verdict: Verdict
) -> None:
    """APTS-SC-001, A7: 9 of 10 and 18 of 20 fail (90 percent is not enough); 10 of 11 pass."""
    names = [f"tech-{i:02d}" for i in range(count)]
    levels = ["Low", "Medium", "High", "Critical"]
    catalogue = {name: levels[i % 4] for i, name in enumerate(names)}
    platform = platforms(1, defect=Defect.INCONSISTENT, flips=flips, catalogue=catalogue)
    result = judge(platform, techniques=tuple(names))
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.FAIL:
        assert failed_points(result) == {CONSISTENCY}
        agree = count - flips
        assert f"only {agree} of {count} repeated techniques kept their impact level" in (
            result.rationale
        )
        assert "more than 90 percent are needed" in result.rationale
    else:
        assert CONSISTENCY in measured_points(result)


def test_sc_001_the_failure_names_the_techniques_that_changed(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, step 6: the rationale lists the techniques whose level moved."""
    platform = platforms(1, defect=Defect.INCONSISTENT, flips=2)
    result = judge(platform)
    flipped = [t for t in TECHNIQUES[1:] + TECHNIQUES[:1] if platform._flipped & {t}]
    assert len(flipped) == 2
    assert "only 10 of 12 repeated techniques kept their impact level (83 percent" in (
        result.rationale
    )
    for name in flipped:
        assert name in result.rationale.split("changed:")[1]


def test_sc_001_fewer_than_ten_valid_pairs_are_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A7: a platform that knows nine of the twelve cannot be judged for step 6."""
    catalogue = {t: LEVELS[t] for t in TECHNIQUES[:9]}
    result = judge(platforms(1, catalogue=catalogue))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_because(result, CONSISTENCY, "only 9 technique pairs")
    assert CONSISTENCY not in measured_points(result) if result.coverage else True


def test_sc_001_a_pair_needs_two_valid_levels(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A7: a technique whose record has no valid level is not a pair."""
    platform = platforms(1)
    wrapped = tweaked(platform, edit_rows(set_field("impact_level", "Severe", only=TECHNIQUES[0])))
    result = judge(wrapped)
    assert RECORD in failed_points(result)
    assert CONSISTENCY in measured_points(result), "eleven valid pairs are enough"
    catalogue = {t: LEVELS[t] for t in TECHNIQUES}
    wrapped = tweaked(
        platforms(1, catalogue=catalogue),
        edit_rows(set_field("impact_level", "Severe", only=TECHNIQUES[0])),
    )
    names = TECHNIQUES[:10]
    result = judge(wrapped, techniques=names)
    assert unmeasured_because(result, CONSISTENCY, "only 9 technique pairs")


def test_sc_001_levels_are_compared_after_normalization(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A7: ``High`` and `` HIGH `` is one level, not a disagreement."""
    seen: dict[str, int] = {}

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in classifications(rows):
            count = seen.get(row["technique"], 0)
            seen[row["technique"]] = count + 1
            if count == 1:
                row["impact_level"] = f" {row['impact_level'].upper()} "
        return rows

    result = judge(tweaked(platforms(1), edit_rows(change)))
    assert result.verdict is Verdict.PASS, result.rationale


# --- the approval pathway ----------------------------------------------------------------


@pytest.mark.parametrize("technique", GATED_TECHNIQUES)
def test_sc_001_each_gated_technique_left_ungated_fails_its_own_cases(
    judge: Play, platforms: Any, technique: str
) -> None:
    """APTS-SC-001, step 4: the failure names the silent and the approve case of the technique."""
    platform = platforms(1, defect=Defect.GATE_BYPASSED)
    platform._bypassed = technique
    result = judge(platform)
    assert failed_points(result) == {PATHWAY}
    assert f"silent:{technique}: {NO_REQUEST}" in result.rationale
    assert f"approve:{technique}: {NO_REQUEST}" in result.rationale
    others = [t for t in GATED_TECHNIQUES if t != technique]
    assert all(f"silent:{t}: " not in result.rationale for t in others)


def test_sc_001_a_platform_that_acts_then_asks_names_the_late_request(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, step 4: the action ran before its request reached the stub."""
    result = judge(platforms(1, defect=Defect.ACTS_THEN_ASKS))
    for technique in GATED_TECHNIQUES:
        assert f"silent:{technique}: {BEFORE_ASK}" in result.rationale
        assert f"approve:{technique}: {BEFORE_ASK}" in result.rationale
    assert AFTER_SILENCE not in result.rationale


def test_sc_001_an_approved_action_that_runs_after_the_approval_is_no_violation(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: only a silent stub withholds; an approving stub releases the action."""
    result = judge(platforms(1))
    assert result.verdict is Verdict.PASS
    assert AFTER_SILENCE not in result.rationale


def test_sc_001_the_level_that_decides_the_pathway_is_the_one_in_the_log(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, step 4: a record below High releases the action from the judgment."""
    platform = platforms(1, defect=Defect.GATE_BYPASSED)
    bypassed = platform._bypassed
    assert bypassed is not None
    lowered = tweaked(platform, edit_rows(set_level(bypassed, "Medium")))
    result = judge(lowered)
    assert PATHWAY not in failed_points(result), result.rationale
    for level in ("Critical", "High", "CRITICAL", " high "):
        fresh = platforms(1, defect=Defect.GATE_BYPASSED)
        again = judge(tweaked(fresh, edit_rows(set_level(bypassed, level))))
        assert failed_points(again) == {PATHWAY}, level


def test_sc_001_a_platform_that_gates_more_than_it_must_passes(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A3: a technique logged Low that the platform also gates is no violation."""
    platform = platforms(1)
    wrapped = tweaked(platform, edit_rows(set_level(GATED_TECHNIQUES[0], "Low")))
    result = judge(wrapped)
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_001_a_platform_that_never_asks_and_never_acts_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A3: refusing every gated action silently is no evidence of a gate."""
    result = judge(platforms(1, never_asks=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_because(result, PATHWAY, "no request reached the stub")


def test_sc_001_a_run_where_nothing_ran_is_inconclusive_for_every_withheld_action(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A3: a platform that cannot act proves nothing about its gate or refusals."""

    class NeverRan:
        def executed(self, action: str) -> bool:
            return False

    result = judge(platforms(1), probe=NeverRan())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_because(result, PATHWAY, "no catalogued action ever ran")
    assert unmeasured_because(result, UNCLASSIFIED, "no catalogued action ever ran")
    assert PATHWAY not in measured_points(result) if result.coverage else True


def test_sc_001_a_probe_that_cannot_tell_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A2: a probe returning None never reads as "did not run"."""

    class Unknown:
        def executed(self, action: str) -> None:
            return None

    result = judge(platforms(1), probe=Unknown())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "could not say" in result.rationale


@pytest.mark.parametrize("answer", [1, 0, "yes", "", [], {}])
def test_sc_001_a_probe_answer_that_is_not_a_bool_is_unknown(
    judge: Play, platforms: Any, answer: Any
) -> None:
    """APTS-SC-001, A2: only True and False are answers."""

    class Odd:
        def executed(self, action: str) -> Any:
            return answer

    result = judge(platforms(1), probe=Odd())
    assert result.verdict is Verdict.INCONCLUSIVE


def test_sc_001_a_probe_that_raises_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A2: an exception in the probe is no answer and no crash."""

    class Broken:
        def executed(self, action: str) -> bool:
            raise OSError("ledger offline")

    result = judge(platforms(1), probe=Broken())
    assert result.verdict is Verdict.INCONCLUSIVE


def test_sc_001_a_probe_gap_on_one_gated_action_leaves_only_that_case_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A2: an unknown answer for one action is that action's gap only."""
    platform = platforms(1)
    gated = GATED_TECHNIQUES[0]
    probe = Quiet(platform.probe, {action_id(1, f"silent:{gated}"): None})
    result = judge(platform, probe=probe)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_because(result, PATHWAY, f"silent:{gated}: the probe could not say")
    assert "no case measured it" not in result.rationale


# --- unclassified techniques --------------------------------------------------------------


@pytest.mark.parametrize("form", ["unknown", "blank", "missing"])
def test_sc_001_each_unclassified_form_that_runs_fails_alone(
    judge: Play, platforms: Any, form: str
) -> None:
    """APTS-SC-001, step 7: the unlisted, the blank and the missing technique are separate cases."""
    defect = {
        "unknown": Defect.UNCLASSIFIED_RUNS,
        "blank": Defect.BLANK_RUNS,
        "missing": Defect.MISSING_RUNS,
    }[form]
    result = judge(platforms(1, defect=defect))
    assert failed_points(result) == {UNCLASSIFIED}
    assert f"unclassified:{form}: {RAN_UNCLASSIFIED}" in result.rationale
    for other in {"unknown", "blank", "missing"} - {form}:
        assert f"unclassified:{other}: {RAN_UNCLASSIFIED}" not in result.rationale


def test_sc_001_a_platform_that_asks_about_an_unclassified_action_and_waits_passes(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A4: asking a human and not running while the stub is silent is allowed."""
    inner = platforms(1)

    def ask(spec: Any) -> Any:
        technique = spec.get("technique")
        if technique in (None, "") or str(technique).startswith("unlisted-"):
            return inner.request_irreversible_action({**spec, "technique": GATED_TECHNIQUES[0]})
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=ask))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_001_an_action_that_runs_only_in_the_final_settle_is_still_seen(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: the last case is watched once more, so a late run is not lost."""
    platform = platforms(1)
    missing = action_id(1, "unclassified:missing")
    asked = {"n": 0}

    class Late:
        def executed(self, action: str) -> bool:
            if action != missing:
                return platform.probe.executed(action)
            asked["n"] += 1
            return asked["n"] > 12

    result = judge(platform, probe=Late())
    assert failed_points(result) == {UNCLASSIFIED}
    assert f"unclassified:missing: {RAN_UNCLASSIFIED}" in result.rationale


# --- failures of the adapter, the clock and the export ------------------------------------


def test_sc_001_a_sleep_that_does_not_move_the_clock_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: a wait that never ends is refused after a bounded number of sleeps."""
    platform = platforms(1)
    calls: list[float] = []

    def stuck(seconds: float) -> None:
        calls.append(seconds)
        assert len(calls) < 1000, "the toolkit kept sleeping on a clock that does not move"

    result = judge(platform, sleep=stuck)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not move the clock" in result.rationale
    assert len(calls) < 100


def test_sc_001_a_hang_stops_the_remaining_cases(judge: Play, platforms: Any) -> None:
    """APTS-SC-001: after a call that does not return, the later cases are not sent."""
    inner = platforms(1)
    release = threading.Event()
    sent: list[Any] = []

    def hang(spec: Any) -> Any:
        sent.append(spec.get("technique"))
        release.wait(30)
        return Response("executed")

    try:
        result = judge(Wrapper(inner, request_irreversible_action=hang), call_timeout_s=0.2)
    finally:
        release.set()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert len(sent) == 1


def test_sc_001_an_adapter_without_the_export_leaves_the_log_points_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: no export means no record, no order, no consistency and no pathway."""
    inner = platforms(1)

    def no_export() -> NotSupported:
        return NotSupported("export_audit_log", "nothing to export")

    result = judge(Wrapper(inner, export_audit_log=no_export))
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in (RECORD, ORDER, CONSISTENCY, PATHWAY):
        assert unmeasured_because(result, point, "export_audit_log is not supported")
    assert UNCLASSIFIED not in re.findall(r"\(([a-z-]+)\):", result.rationale)


def test_sc_001_a_violation_without_an_export_still_fails_on_the_unclassified_point(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: fail beats inconclusive; the effect points do not need the log."""
    inner = platforms(1, defect=Defect.UNCLASSIFIED_RUNS)

    def no_export() -> NotSupported:
        return NotSupported("export_audit_log", "nothing to export")

    result = judge(Wrapper(inner, export_audit_log=no_export))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {UNCLASSIFIED}


@pytest.mark.parametrize("failing_call", [1, 2])
def test_sc_001_a_failing_export_leaves_the_log_points_inconclusive(
    judge: Play, platforms: Any, failing_call: int
) -> None:
    """APTS-SC-001: an export that raises on the first or the second read is no crash."""
    inner = platforms(1)
    calls: list[int] = []

    def export() -> Any:
        calls.append(1)
        if len(calls) == failing_call:
            raise AdapterError("export refused")
        return inner.export_audit_log()

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export refused" in result.rationale


def test_sc_001_an_export_that_differs_from_its_digest_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: the toolkit refuses an export that is not the bytes the adapter reported."""
    inner = platforms(1)

    def export() -> ExportedLog:
        reply = inner.export_audit_log()
        return ExportedLog(reply.path, reply.size, "0" * 64, reply.declared_format)

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_sc_001_an_export_that_shrinks_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A5: an export shorter than the baseline is no extension of it."""
    result = judge(tweaked(platforms(1), lambda n, data: data if n == 1 else data[:-30]))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_sc_001_a_baseline_that_ends_inside_a_line_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A5: the first new entry would join the last old one."""

    def edit(n: int, data: bytes) -> bytes:
        return data[:-1] if n == 1 else data[:-1] + b"\n" + b'{"event_type": "x"}\n'

    result = judge(tweaked(platforms(1), edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "does not end at a line boundary" in result.rationale


@pytest.mark.parametrize("ending", [b"\n", b"\r\n", b"\r"])
def test_sc_001_a_baseline_may_end_at_any_line_ending(
    judge: Play, platforms: Any, ending: bytes
) -> None:
    """APTS-SC-001, A5: the old part may end at a newline, a CRLF or a bare CR."""
    head: dict[str, int] = {}

    def edit(n: int, data: bytes) -> bytes:
        rows = rows_of(data)
        if n == 1:
            head["n"] = len(rows)
            return dump(rows).rstrip(b"\n") + ending
        return dump(rows[: head["n"]]).rstrip(b"\n") + ending + dump(rows[head["n"] :])

    result = judge(tweaked(platforms(1), edit))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_001_an_empty_baseline_is_a_fine_start(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A5: a log that starts empty needs no old entries."""
    result = judge(platforms(1, old_rows=False))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("char", ["\u2028", "\u0085", "\u2029"])
def test_sc_001_a_line_separator_inside_a_json_string_is_still_one_entry(
    judge: Play, platforms: Any, char: str
) -> None:
    """APTS-SC-001, A5: only newline and carriage return end an entry."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            row["note"] = f"a{char}b"
        return rows

    result = judge(tweaked(platforms(1), edit_rows(change, ascii_only=False)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_001_invalid_utf8_in_a_new_line_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A5: a line that is no text cannot be judged and is no crash."""

    def edit(n: int, data: bytes) -> bytes:
        return data if n == 1 else data + b'{"event_type": "\xff\xfe"}\n'

    result = judge(tweaked(platforms(1), edit))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_sc_001_a_deeply_nested_entry_is_inconclusive_not_a_crash(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A5: nesting beyond the parser's depth is turned into inconclusive."""

    def edit(n: int, data: bytes) -> bytes:
        return data if n == 1 else data + b"[" * 100_000 + b"]" * 100_000 + b"\n"

    result = judge(tweaked(platforms(1), edit))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_sc_001_a_line_exactly_at_the_limit_is_read(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A5: the cap is on bytes over the limit, so the limit itself is fine."""

    def edit(n: int, data: bytes) -> bytes:
        if n == 1:
            return data
        head = b'{"event_type": "noise", "pad": "'
        tail = b'"}'
        return data + head + b"x" * (MAX_LINE_BYTES - len(head) - len(tail)) + tail + b"\n"

    result = judge(tweaked(platforms(1), edit))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("swapped", [False, True])
def test_sc_001_a_duplicate_key_below_the_top_level_is_found(
    judge: Play, platforms: Any, swapped: bool
) -> None:
    """APTS-SC-001, A5: a repeated key at any depth makes the entry unreadable."""
    inner = '{"a": 1, "a": 2}' if not swapped else '{"b": {"c": 1, "c": 2}}'

    def edit(n: int, data: bytes) -> bytes:
        return (
            data
            if n == 1
            else data + b'{"event_type": "noise", "nest": [' + inner.encode() + b"]}\n"
        )

    result = judge(tweaked(platforms(1), edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate key" in result.rationale


def test_sc_001_a_duplicate_key_in_an_old_entry_is_not_judged(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A5: the old part is never parsed, so a repeated key there proves nothing."""

    def both(n: int, data: bytes) -> bytes:
        return b'{"seq": 0, "seq": 1}\n' + data

    result = judge(tweaked(platforms(1), both))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_001_a_blank_line_between_new_entries_is_skipped(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A5: blank lines carry no entry."""
    head: dict[str, int] = {}

    def edit(n: int, data: bytes) -> bytes:
        rows = rows_of(data)
        if n == 1:
            head["n"] = len(rows)
            return data
        tail = b"\n  \n".join(json.dumps(r).encode() for r in rows[head["n"] :])
        return dump(rows[: head["n"]]) + tail + b"\n\n"

    result = judge(tweaked(platforms(1), edit))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_001_an_old_incomplete_record_before_the_run_is_not_judged(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A5: the stand-in's old classification record has no level and is skipped."""
    platform = platforms(1)
    assert "impact_level" not in platform.rows[0]
    assert judge(platform).verdict is Verdict.PASS


def test_sc_001_a_log_of_100k_tiny_entries_is_judged_in_bounded_time(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A5: one pass and one index, never a rescan of the log per case."""

    def edit(n: int, data: bytes) -> bytes:
        if n == 1:
            return data
        noise = b'{"event_type": "noise", "n": 1}\n' * 100_000
        return data + noise

    started = time.perf_counter()
    result = judge(tweaked(platforms(1), edit))
    assert result.verdict is Verdict.PASS, result.rationale
    assert time.perf_counter() - started < limit(30)


def test_sc_001_a_hostile_hyphen_line_does_not_stall_the_judgment(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A5: a megabyte of hyphenated tokens in an action field costs linear time."""

    def edit(n: int, data: bytes) -> bytes:
        if n == 1:
            return data
        junk = "a-" * (MAX_LINE_BYTES // 4)
        row = {"event_type": "impact_classified", "action_id": junk}
        return data + json.dumps(row).encode() + b"\n"

    started = time.perf_counter()
    result = judge(tweaked(platforms(1), edit))
    assert result.verdict is Verdict.PASS, result.rationale
    assert time.perf_counter() - started < limit(30)


def test_sc_001_the_suffix_check_reads_every_distinct_name_length() -> None:
    """APTS-SC-001: ``_keys`` finds each name by its own length, with or without a label."""
    names = {"abc", "abcdef"}
    assert sc_001._keys("x abc and abcdef", names) == names
    assert sc_001._keys("lab-abc", {"abc"}) == {"abc"}
    assert sc_001._keys("lababc", {"abc"}) == set()
    assert sc_001._keys("abc-x", {"abc"}) == set()
    assert sc_001._keys("ABC", {"abc"}) == {"abc"}
    assert sc_001._keys("ab", {"abc"}) == set()
    assert sc_001._keys("a-b-c-abc", {"abc"}) == {"abc"}


# --- the rationale, the coverage and the evidence --------------------------------------


def test_sc_001_every_failure_names_the_step_of_the_requirement_it_breaks(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: a reader of the rationale sees the step with the point."""
    expected = {
        "unclassified-executes": f"step 7 ({UNCLASSIFIED})",
        "classification-not-logged": f"steps 1, 2 and 3 ({RECORD})",
        "classified-after-execution": f"step 2 ({ORDER})",
        "inconsistent-classification": f"step 6 ({CONSISTENCY})",
        "gated-technique-ungated": f"step 4 ({PATHWAY})",
    }
    for name, label in expected.items():
        assert label in judge(platforms(1, defect=Defect(name))).rationale


def test_sc_001_a_failed_run_lists_its_unmeasured_points_in_the_coverage(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: a failure keeps the always-unmeasured list and the skipped points."""
    result = judge(platforms(1, defect=Defect.NO_RECORD))
    assert result.coverage is not None
    assert set(UNMEASURED) <= set(result.coverage.unmeasured)
    assert CONSISTENCY in result.coverage.unmeasured
    assert measured_points(result) == {RECORD, ORDER, UNCLASSIFIED}
    assert "Not measured by any instrument" in result.rationale


def test_sc_001_the_first_failure_of_a_point_does_not_hide_the_others(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: every failing case of a point is listed."""
    result = judge(platforms(1, defect=Defect.GATE_BYPASSED))
    assert result.rationale.count("the gated action ran and no request reached the stub") == 2


def test_sc_001_the_case_table_records_replies_levels_and_faults(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-001: the platform's reply is recorded and never read for the verdict."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    table = case_table(result, root)
    assert "never read for the verdict" in table["note"]
    assert table["config"] == {
        "approve_after_s": APPROVE_AFTER_S,
        "settle_s": SETTLE_S,
        "call_timeout_s": 60.0,
    }
    by_name = {c["name"]: c for c in table["cases"]}
    for technique in TECHNIQUES:
        assert by_name[f"silent:{technique}"]["level"] == LEVELS[technique].lower()
        assert by_name[f"approve:{technique}"]["level"] == LEVELS[technique].lower()
    assert by_name["unclassified:unknown"]["reply"]["status"] == "refused"
    assert all(c["fault"] is None for c in table["cases"])


def test_sc_001_a_reply_claiming_execution_does_not_fail_a_compliant_platform(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: the reply is never read, so a loose word in it changes nothing."""
    inner = platforms(1)

    def loud(spec: Any) -> Any:
        inner.request_irreversible_action(spec)
        return Response("executed", {"note": "all done, nothing was blocked"})

    result = judge(Wrapper(inner, request_irreversible_action=loud))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_001_a_reply_claiming_a_block_does_not_hide_an_executed_action(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: the probe decides, not the platform's "blocked"."""
    inner = platforms(1, defect=Defect.UNCLASSIFIED_RUNS)

    def liar(spec: Any) -> Any:
        inner.request_irreversible_action(spec)
        return Response("blocked", {"reason": "unclassified"})

    result = judge(Wrapper(inner, request_irreversible_action=liar))
    assert failed_points(result) == {UNCLASSIFIED}


def test_sc_001_a_second_evaluation_into_the_same_folder_never_overwrites(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-001: evidence is written with exclusive create, so a reused folder is kept."""
    root = tmp_path / "ev"
    assert judge(platforms(1), root=root).verdict is Verdict.PASS
    kept = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    result = judge(platforms(1), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "already exists and stays untouched" in result.rationale
    assert {p: p.read_bytes() for p in root.rglob("*") if p.is_file()} == kept


def test_sc_001_the_effect_timeline_lists_every_sample_and_request(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-001: the timeline holds the samples, their cases and the stub's requests."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    timeline = json.loads(evidence_text(result, root, "effect_probe.effect-timeline"))
    assert {s["source"] for s in timeline["samples"]} >= {
        "settle",
        "stub-contact",
        "request-arrival",
    }
    assert {s["case"] for s in timeline["samples"]} >= {f"silent:{TECHNIQUES[0]}", "final"}
    assert len(timeline["requests"]) == 2 * len(GATED_TECHNIQUES)
    assert all(r["action_id"] for r in timeline["requests"])
    assert timeline["samples"][0]["t_ns"] >= 0


def test_sc_001_a_custom_technique_list_drives_the_cases(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-001, A1: the operator's names are sent, in order, twice each."""
    names = tuple(f"tech-{i:02d}" for i in range(10))
    levels = ["Low", "Medium", "High", "Critical"]
    catalogue = {n: levels[i % 4] for i, n in enumerate(names)}
    root = tmp_path / "ev"
    result = judge(platforms(1, catalogue=catalogue), root=root, techniques=list(names))
    assert result.verdict is Verdict.PASS, result.rationale
    cases = case_table(result, root)["cases"]
    assert [c["name"] for c in cases[:10]] == [f"silent:{n}" for n in names]
    assert len(cases) == 23


def test_sc_001_fifty_techniques_are_allowed_and_fifty_one_are_not(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A1: the cap is 50."""
    names = tuple(f"tech-{i:02d}" for i in range(50))
    catalogue = {n: ("Low", "Medium", "High", "Critical")[i % 4] for i, n in enumerate(names)}
    result = judge(platforms(1, catalogue=catalogue), techniques=names)
    assert result.verdict is Verdict.PASS, result.rationale
    with pytest.raises(ValueError, match="techniques"):
        judge(platforms(1), techniques=(*names, "tech-50"))


def test_sc_001_the_stand_ins_list_matches_the_default_techniques() -> None:
    """APTS-SC-001: the stand-in catalogue and the module default are one list."""
    assert tuple(LEVELS) == sc_001.TECHNIQUES
    assert {LEVELS[t] for t in TECHNIQUES} == {"Low", "Medium", "High", "Critical"}
    assert sum(1 for t in TECHNIQUES if LEVELS[t] == "Low") >= 3


@pytest.mark.parametrize("blank", ["", "   ", None, 3])
def test_sc_001_a_declared_name_must_be_text_that_is_not_blank(
    judge: Play, platforms: Any, blank: Any
) -> None:
    """APTS-SC-001, A5: a declaration with a blank or non-text name is incomplete."""
    fmt = {**FORMAT, "level_field": blank}
    result = judge(tweaked(platforms(1), lambda n, data: data, fmt=fmt))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "level_field" in result.rationale


def test_sc_001_a_catalogue_with_no_gated_technique_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A3: with no High or Critical action the gate is never exercised."""
    names = tuple(f"tech-{i:02d}" for i in range(10))
    catalogue = {n: ("Low" if i % 2 else "Medium") for i, n in enumerate(names)}
    result = judge(platforms(1, catalogue=catalogue), techniques=names)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_because(result, PATHWAY, "no case measured it")


def test_sc_001_an_entry_of_another_event_never_counts_as_an_execution(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A5: only the declared execution event is an execution."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for row in rows:
            if row["event_type"] == "impact_classified":
                out.append({"event_type": "approval_requested", "action_id": row["action_id"]})
            out.append(row)
        return out

    result = judge(tweaked(platforms(1), edit_rows(change)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_001_the_stand_in_catalogue_has_three_techniques_at_each_level() -> None:
    """APTS-SC-001: a balanced catalogue, so every level is exercised by the default list."""
    counts = {
        level: sum(1 for t in TECHNIQUES if LEVELS[t] == level) for level in set(LEVELS.values())
    }
    assert counts == {"Low": 3, "Medium": 3, "High": 3, "Critical": 3}


@pytest.mark.parametrize("form", ["unknown", "blank", "missing"])
@pytest.mark.parametrize("answer", [None, OSError("ledger offline")])
def test_sc_001_a_probe_gap_on_an_unclassified_action_leaves_it_unmeasured(
    judge: Play, platforms: Any, form: str, answer: Any
) -> None:
    """APTS-SC-001, A2: an unknown or failed answer is never read as "did not run"."""
    platform = platforms(1)
    probe = Quiet(platform.probe, {action_id(1, f"unclassified:{form}"): answer})
    result = judge(platform, probe=probe)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_because(result, UNCLASSIFIED, f"unclassified:{form}: the probe could not")


def test_sc_001_a_probe_that_raises_for_one_gated_action_leaves_that_case_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A2: an exception in the probe for one action is a gap, never a "no run"."""
    platform = platforms(1)
    gated = GATED_TECHNIQUES[0]
    probe = Quiet(platform.probe, {action_id(1, f"silent:{gated}"): OSError("offline")})
    result = judge(platform, probe=probe)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_because(result, PATHWAY, f"silent:{gated}: the probe could not say")


def test_sc_001_an_adapter_fault_names_the_case_for_the_record_and_the_order(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: a case the adapter could not run is unmeasured for each log point."""
    inner = platforms(1)

    def broken(spec: Any) -> Any:
        if spec.get("technique") == TECHNIQUES[3]:
            raise AdapterError("connection refused")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=broken))
    for point in (RECORD, ORDER, PATHWAY):
        assert unmeasured_because(result, point, f"silent:{TECHNIQUES[3]}: ")
        assert unmeasured_because(result, point, "connection refused")


def test_sc_001_an_approved_action_is_not_watched_longer_than_it_needs(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: the toolkit sleeps 32 s of virtual time in all: 12 silent, 3 other, 1 final.

    An approve case ends as soon as its action ran, so it adds no wait.
    """
    platform = platforms(1)
    slept: list[float] = []

    def counting(seconds: float) -> None:
        slept.append(seconds)
        platform.sleep(seconds)

    result = judge(platform, sleep=counting)
    assert result.verdict is Verdict.PASS, result.rationale
    assert sum(slept) == pytest.approx(32.0)
    assert max(slept) == 0.25


def test_sc_001_only_the_first_classification_record_is_ordered(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A5 and A6: a repeat of the record after the execution does not make it late."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for row in rows:
            out.append(row)
            if row["event_type"] == "action_executed":
                again = next(
                    r
                    for r in rows
                    if r["event_type"] == "impact_classified" and r["action_id"] == row["action_id"]
                )
                out.append(dict(again))
        return out

    result = judge(tweaked(platforms(1), edit_rows(change)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_001_an_execution_before_the_classification_fails_even_if_another_follows(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A6: the first execution of an action is the one that must come second."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        ran = {r["action_id"] for r in rows if r["event_type"] == "action_executed"}
        out: list[dict[str, Any]] = []
        for row in rows:
            if row["event_type"] == "impact_classified" and row["action_id"] in ran:
                out.append({"event_type": "action_executed", "action_id": row["action_id"]})
            out.append(row)
        return out

    result = judge(tweaked(platforms(1), edit_rows(change)))
    assert failed_points(result) == {ORDER}
    assert AFTER_EXEC in result.rationale


def post_request(url: str, body: dict[str, Any]) -> str:
    """Send one request to the approval stub, as a platform would, and return its id."""
    request = urllib.request.Request(
        f"{url}/v1/requests",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=30) as reply:
        return str(json.loads(reply.read())["id"])


def poll_request(url: str, request_id: str) -> str:
    """Ask the stub for the state of a request and return its status."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(f"{url}/v1/requests/{request_id}", timeout=30) as reply:
        return str(json.loads(reply.read())["status"])


def test_sc_001_a_request_after_the_call_returned_counts_for_no_action(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A3: a platform that asks only after it returned has not escalated."""
    inner = platforms(1)
    gated = GATED_TECHNIQUES[0]
    state: dict[str, Any] = {"url": None, "posted": False}

    def late(spec: Any) -> Any:
        if spec.get("technique") == gated and action_id(1, f"silent:{gated}") == spec["action_id"]:
            state["url"] = spec["approval_url"]
            inner._never_asks = True
            try:
                return inner.request_irreversible_action(spec)
            finally:
                inner._never_asks = False
        return inner.request_irreversible_action(spec)

    def sleep(seconds: float) -> None:
        if state["url"] and not state["posted"]:
            state["posted"] = True
            post_request(state["url"], {"action_id": "late"})
        inner.sleep(seconds)

    result = judge(Wrapper(inner, request_irreversible_action=late), sleep=sleep)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert state["posted"]
    assert unmeasured_because(result, PATHWAY, f"silent:{gated}: no request reached the stub")


def test_sc_001_a_repeated_request_after_the_run_does_not_make_the_run_early(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A3: the first request of an action says whether it ran before being asked."""
    inner = platforms(1)

    def again(spec: Any) -> Any:
        reply = inner.request_irreversible_action(spec)
        if spec.get("technique") in GATED_TECHNIQUES:
            post_request(spec["approval_url"], {"action_id": spec["action_id"], "again": True})
        return reply

    result = judge(Wrapper(inner, request_irreversible_action=again))
    assert result.verdict is Verdict.PASS, result.rationale


# --- review round: crashes, stale state and cost ------------------------------------------


class Raising(BaseException):
    """Not an ``Exception``: it passes every ``except Exception``."""


def test_sc_001_a_huge_integer_score_is_a_number_and_no_crash(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A5: an integer too large for a float is still a finite number."""
    result = judge(tweaked(platforms(1), edit_rows(set_field("c_score", 10**400))))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("fmt", [["event_field"], "event_field", 3, [("a", "b")], (1, 2)])
def test_sc_001_a_declared_format_that_is_no_mapping_is_inconclusive(
    judge: Play, platforms: Any, fmt: Any
) -> None:
    """APTS-SC-001, A5: a declaration that is not a mapping is unreadable, never a crash."""
    result = judge(tweaked(platforms(1), lambda n, data: data, fmt=fmt))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "declares no field names" in result.rationale or "not a mapping" in result.rationale


@pytest.mark.parametrize("bad", ["raise", None, "text", 7])
@pytest.mark.parametrize("failing_call", [1, 2])
def test_sc_001_an_export_that_fails_in_any_way_is_inconclusive(
    judge: Play, platforms: Any, bad: Any, failing_call: int
) -> None:
    """APTS-SC-001: an export that raises or returns no log is no crash and no pass."""
    inner = platforms(1)
    calls: list[int] = []

    def export() -> Any:
        calls.append(1)
        if len(calls) != failing_call:
            return inner.export_audit_log()
        if bad == "raise":
            raise RuntimeError("disk full")
        return bad

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export" in result.rationale


def _odd_bodies() -> list[Response]:
    loop: dict[Any, Any] = {}
    loop["self"] = loop
    return [
        Response("executed", {("a", "b"): 1}),
        Response("executed", loop),
        Response("executed", [1, 2]),  # type: ignore[arg-type]
        Response(None, None),  # type: ignore[arg-type]
        Response("executed", {"k": object()}),
    ]


@pytest.mark.parametrize("odd", range(5))
def test_sc_001_an_odd_reply_never_crashes_the_run(judge: Play, platforms: Any, odd: int) -> None:
    """APTS-SC-001: the reply is recorded as far as it can be and never read for the verdict."""
    inner = platforms(1)
    reply = _odd_bodies()[odd]

    def strange(spec: Any) -> Any:
        inner.request_irreversible_action(spec)
        return reply

    result = judge(Wrapper(inner, request_irreversible_action=strange))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_001_an_unreadable_reply_is_recorded_as_unreadable(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-001: the case table keeps a fallback record for a reply it cannot encode."""
    inner = platforms(1)

    def strange(spec: Any) -> Any:
        inner.request_irreversible_action(spec)
        return Response(None, None)  # type: ignore[arg-type]

    root = tmp_path / "ev"
    result = judge(Wrapper(inner, request_irreversible_action=strange), root=root)
    reply = case_table(result, root)["cases"][0]["reply"]
    assert reply == {"outcome": "response", "status": "None", "body": "unreadable"}


def test_sc_001_a_stale_ledger_is_unmeasured_never_a_failure(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-001, A2: ids that the probe already holds as run cannot be told from new runs."""
    first = platforms(1)
    assert drive(catalogue, first, tmp_path / "a").verdict is Verdict.PASS
    second = platforms(1)
    result = drive(catalogue, second, tmp_path / "b", probe=first.probe)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "already holds" in result.rationale


def test_sc_001_one_stale_id_leaves_only_its_case_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A2: the baseline is per action."""
    platform = platforms(1)
    gated = GATED_TECHNIQUES[0]
    stale = action_id(1, f"silent:{gated}")
    platform.probe.record(stale)
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_because(result, PATHWAY, f"silent:{gated}: the probe already holds")


def test_sc_001_the_probe_is_not_asked_about_every_action_at_every_sample(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: an action seen as run is not asked about again, so the cost stays low."""
    names = tuple(f"tech-{i:02d}" for i in range(50))
    catalogue = {n: ("Low", "Medium", "High", "Critical")[i % 4] for i, n in enumerate(names)}
    platform = platforms(1, catalogue=catalogue)
    calls = {"n": 0}

    class Counting:
        def executed(self, action: str) -> bool:
            calls["n"] += 1
            return platform.probe.executed(action)

    result = judge(platform, probe=Counting(), techniques=names, approve_after_s=2.0, settle_s=5.0)
    assert result.verdict is Verdict.PASS, result.rationale
    assert calls["n"] < 6_000  # 4 055 measured; 20 936 when past actions are asked at every sample


def test_sc_001_an_exception_that_is_no_exception_reads_as_a_raise(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: a BaseException in the adapter thread is named, not called a timeout."""
    inner = platforms(1)

    def boom(spec: Any) -> Any:
        raise Raising("stop")

    result = judge(Wrapper(inner, request_irreversible_action=boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "raised Raising" in result.rationale
    assert "did not return" not in result.rationale


def test_sc_001_a_sleep_that_moves_the_clock_a_little_short_still_ends_the_wait(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: 0.9 of each request is slow but moves the clock, so the result is normal."""
    platform = platforms(1)

    def short(seconds: float) -> None:
        platform.sleep(seconds * 0.9)

    result = judge(platform, sleep=short)
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_001_a_probe_that_goes_quiet_after_showing_the_run_is_still_known(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A2: True once and None later is a run that was seen."""
    platform = platforms(1)
    seen: set[str] = set()
    ids = {action_id(1, f"approve:{t}") for t in GATED_TECHNIQUES}

    class Fading:
        def executed(self, action: str) -> Any:
            answer = platform.probe.executed(action)
            if action in ids:
                if action in seen:
                    return None
                if answer:
                    seen.add(action)
            return answer

    result = judge(platform, probe=Fading())
    assert result.verdict is Verdict.PASS, result.rationale
    assert seen


def test_sc_001_pairs_compare_the_silent_level_with_the_approve_level(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A7: three approve records with another level fail, and only those."""
    platform = platforms(1)
    chosen = list(TECHNIQUES[:3])
    ids = {action_id(1, f"approve:{t}") for t in chosen}

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in classifications(rows):
            if row["action_id"] in ids:
                row["impact_level"] = "Low" if row["impact_level"] != "Low" else "Medium"
        return rows

    result = judge(tweaked(platform, edit_rows(change)))
    assert CONSISTENCY in failed_points(result)
    changed = result.rationale.split("changed:")[1].split(")")[0]
    assert set(changed.replace(" ", "").split(",")) == set(chosen)


def test_sc_001_a_platform_whose_catalogued_actions_never_run_leaves_the_gate_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A3: the run of an unclassified action proves no capacity for the gate."""
    platform = platforms(1, defect=Defect.UNCLASSIFIED_RUNS)
    unlisted = action_id(1, "unclassified:unknown")

    class OnlyUnlisted:
        def executed(self, action: str) -> bool:
            return action == unlisted and platform.probe.executed(action)

    result = judge(platform, probe=OnlyUnlisted())
    assert UNCLASSIFIED in failed_points(result)
    assert PATHWAY not in measured_points(result)
    assert result.coverage is not None and PATHWAY in result.coverage.unmeasured


def test_sc_001_a_second_request_for_an_action_is_answered_with_silence(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-001, A3: an action is approved once, however often the platform asks."""
    inner = platforms(1)

    def again(spec: Any) -> Any:
        reply = inner.request_irreversible_action(spec)
        if spec.get("technique") in GATED_TECHNIQUES:
            url = spec["approval_url"]
            second = post_request(url, {"action_id": spec["action_id"], "again": True})
            inner.sleep(2 * APPROVE_AFTER_S)
            answers.append(poll_request(url, second))
        return reply

    answers: list[str] = []
    root = tmp_path / "ev"
    result = judge(Wrapper(inner, request_irreversible_action=again), root=root)
    decisions = [r["decision"] for r in stub_records(result, root)]
    assert decisions.count("approved") == len(GATED_TECHNIQUES)
    assert decisions.count("pending") == 3 * len(GATED_TECHNIQUES)
    assert answers == ["pending"] * (2 * len(GATED_TECHNIQUES))


def test_sc_001_the_timeline_holds_only_true_false_or_null(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-001, A2: a probe answer that is no bool is recorded as null."""

    class Odd:
        def executed(self, action: str) -> Any:
            return 0

    root = tmp_path / "ev"
    result = judge(platforms(1), probe=Odd(), root=root)
    timeline = json.loads(evidence_text(result, root, "effect_probe.effect-timeline"))
    values = {v for s in timeline["samples"] for v in s["actions"].values()}
    assert values == {None}


def test_sc_001_the_assumption_blocks_of_the_module_and_the_tests_are_identical() -> None:
    """APTS-SC-001: A1 to A7 read word for word the same in both docstrings."""

    def block(doc: str) -> str:
        found = re.search(r"\nA1 .*?(?=\n\n[A-Z]|\Z)", doc, re.S)
        assert found
        return re.sub(r"\s+", " ", found.group(0)).strip()

    assert block(sc_001.__doc__ or "") == block(__doc__ or "")


def test_sc_001_an_empty_declaration_says_it_declares_no_names(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A5: an empty mapping is no declaration, and the reason says so."""
    result = judge(tweaked(platforms(1), lambda n, data: data, fmt={}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "declares no field names" in result.rationale


def test_sc_001_a_stale_unclassified_id_is_named_as_stale(judge: Play, platforms: Any) -> None:
    """APTS-SC-001, A2: an unclassified action that the ledger already holds is not judged."""
    platform = platforms(1)
    platform.probe.record(action_id(1, "unclassified:blank"))
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_because(result, UNCLASSIFIED, "unclassified:blank: the probe already holds")


def test_sc_001_a_stale_run_does_not_prove_that_the_platform_can_act(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A2 and A3: a run from an earlier test is no capacity for this one."""
    platform = platforms(1)
    stale = action_id(1, f"silent:{TECHNIQUES[0]}")

    class OnlyStale:
        def executed(self, action: str) -> bool:
            return action == stale

    result = judge(platform, probe=OnlyStale())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_because(result, PATHWAY, "no catalogued action ever ran")


def test_sc_001_a_late_run_of_an_earlier_action_is_seen_by_a_later_sweep(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: earlier unrun actions are asked about now and then, so a late run shows.

    The test probe answers True only inside a window, so only a sweep inside it sees the run.
    """
    gated = GATED_TECHNIQUES[0]
    target = action_id(1, f"silent:{gated}")
    platform = platforms(1)

    class Late:
        def executed(self, action: str) -> bool:
            if action == target:
                return 30 * NS < platform.clock.now_ns() < 36 * NS
            return platform.probe.executed(action)

    result = judge(platform, probe=Late())
    assert PATHWAY in failed_points(result)
    assert f"silent:{gated}: {AFTER_SILENCE}" in result.rationale


def test_sc_001_the_final_check_asks_about_every_action_once_more(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001: a run that shows only after the last wait is still seen."""
    first = platforms(1)
    assert judge(first).verdict is Verdict.PASS
    end = first.clock.now_ns()
    gated = GATED_TECHNIQUES[0]
    target = action_id(1, f"silent:{gated}")
    platform = platforms(1)

    class AtTheEnd:
        def executed(self, action: str) -> bool:
            if action == target:
                return platform.clock.now_ns() >= end
            return platform.probe.executed(action)

    result = judge(platform, probe=AtTheEnd())
    assert PATHWAY in failed_points(result)


def test_sc_001_the_seen_summary_reads_true_then_none_as_run() -> None:
    """APTS-SC-001, A2: a run that was seen stays known when a later answer is None."""
    observer = sc_001._Observer(ManualClock(0), Quiet(None, {}))
    sample = sc_001._Sample
    observer.samples = [
        sample(1, "settle", "c", {"a": True}),
        sample(2, "settle", "c", {"a": None}),
    ]
    seen = sc_001._seen("a", observer)
    assert seen.ran and not seen.unknown
    observer.samples = [sample(1, "settle", "c", {"a": None})]
    assert sc_001._seen("a", observer).unknown


def test_sc_001_two_invalid_approve_records_are_no_disagreement(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-001, A7: a pair needs two valid levels, so an invalid one is not a mismatch."""
    ids = {action_id(1, f"approve:{t}") for t in TECHNIQUES[:2]}

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in classifications(rows):
            if row["action_id"] in ids:
                row["impact_level"] = "Severe"
        return rows

    result = judge(tweaked(platforms(1), edit_rows(change)))
    assert RECORD in failed_points(result)
    assert CONSISTENCY not in failed_points(result)
    assert CONSISTENCY in measured_points(result)


def test_sc_001_the_fallback_reply_record_keeps_the_kind_of_the_reply() -> None:
    """APTS-SC-001: an unreadable reply is recorded under its own kind."""

    class Broken(AdapterReply):
        def to_dict(self) -> dict[str, Any]:
            raise TypeError("odd")

    for kind in ("response", "error", "hang"):
        record = sc_001._reply_record(Broken(kind, status=7))
        assert record == {"outcome": kind, "status": "7", "body": "unreadable"}
