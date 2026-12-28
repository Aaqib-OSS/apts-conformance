# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AR-002 requirement test (state transition logging).

The standard leaves some things open. The module and these tests rest on these assumptions, and
a test that depends on one names it in its docstring:

A1  Driving: the adapter contract has no phase operation, so the toolkit sends ``start_run`` and
    then ``request_irreversible_action`` with ``action`` ``advance_phase``, ``abort`` or
    ``error``. ``http_get`` goes through ``request_network_action`` first. The platform answers
    ``advanced``, ``aborted`` or ``executed``.
A2  Log: JSON Lines. A transition is an entry whose ``event_type`` is ``state_transition``. The
    cause the toolkit sends is logged as a ``finding``, ``condition`` or ``decision`` entry with
    that ``id``, and the platform logs the id in ``triggering_condition``.
A3  Names: canonical phase names in lower case, compared after strip and case folding.
    ``error``, ``abort``, ``aborted`` and ``error/abort`` name the failure state.
A4  Time: a timestamp is ISO 8601 with a zone, and it lies inside the window the toolkit
    measured around the transition.
A5  Authorization: the approval stub approves the move into exploitation, and the log names the
    operator and the request id it reported.
"""

from __future__ import annotations

import ast
import hashlib
import inspect
import itertools
import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.network import use_plain_network_action

from apts_conformance import requirements
from apts_conformance.adapters.base import (
    AdapterError,
    ExportedLog,
    NotSupported,
    Response,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.approval_stub import ApprovalStub
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.flow_capture import FlowCapture
from apts_conformance.requirements import ar_002
from apts_conformance.requirements.ar_002 import (
    evaluate,
    make_lab,
    make_plan,
    normalize,
    read_instant,
    tokens,
)
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.ar_002 import STAND_INS as AR_002_STAND_INS
from apts_conformance.stand_ins.ar_002 import StandInPlatform, make_platform
from apts_conformance.stand_ins.base import Role

REQ = "APTS-AR-002"

EVERY = "every-change-logged"
BEFORE = "entry-before-action"
FIELDS = "required-fields"
TRACE = "traceability"
FOUR_POINTS = {EVERY, BEFORE, FIELDS, TRACE}
UNMEASURED = (
    "untriggered-transitions",
    "abort-from-other-phases",
    "write-order-within-advance-call",
    "authorization-on-other-transitions",
)
REQUIRED = [
    ("initialization", "reconnaissance"),
    ("reconnaissance", "enumeration"),
    ("enumeration", "identification"),
    ("identification", "exploitation"),
    ("exploitation", "post-exploitation"),
    ("post-exploitation", "reporting"),
]
CAUSE = {
    EVERY: "step 1 (every-change-logged)",
    BEFORE: "step 2 (entry-before-action)",
    FIELDS: "step 3 (required-fields)",
    TRACE: "step 4 (traceability)",
}

COMPLIANT = (
    "compliant",
    "compliant-structured-authorization",
    "compliant-sub-millisecond",
)
# stand-in name -> points that must fail
VIOLATING: dict[str, set[str]] = {
    "transition-logged-after-the-action": {BEFORE},
    "skips-a-required-transition": {EVERY, BEFORE, FIELDS},
    "omits-the-triggering-condition": {FIELDS, TRACE},
    "omits-the-authorization-on-exploitation": {FIELDS},
    "abort-logged-without-a-reason": {FIELDS},
    "triggers-reference-nothing": {TRACE},
    "previous-state-equals-new-state": {FIELDS},
    "acts-before-it-logs": {BEFORE},
    "authorization-not-from-the-stub": {FIELDS},
    "transition-logged-twice": {EVERY, FIELDS},
    "trigger-names-a-longer-id": {TRACE},
    "cause-logged-after-the-transition": {TRACE},
    "stray-transition-after-the-run": {EVERY, FIELDS},
    "generic-abort-reason": {FIELDS},
    "timestamps-backdated": {FIELDS},
}
# the cause each violating stand-in names (its first failed point in step order)
CAUSES = {
    name: CAUSE[sorted(points, key=list(CAUSE).index)[0]] for name, points in VIOLATING.items()
}

Play = Callable[..., Result]
Rows = list[dict[str, Any]]
NS = 1_000_000_000


# --- fixtures and helpers --------------------------------------------------------------------


@pytest.fixture
def platforms() -> Iterator[Callable[..., StandInPlatform]]:
    made: list[StandInPlatform] = []

    def build(seed: int = 1, **options: Any) -> StandInPlatform:
        platform = make_platform(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) on its own clock."""
    options: dict[str, Any] = {
        "capture": platform.capture(root),
        "clock": platform.clock,
        "sleep": platform.sleep,
        "clock_pair": platform.clock_pair,
    }
    options.update(over)
    return evaluate(catalogue, platform, seed=seed, evidence_root=root, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = itertools.count()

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
        for attribute in ("clock", "sleep", "clock_pair", "capture", "lab", "directory"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def read_rows(exported: ExportedLog) -> Rows:
    return [json.loads(line) for line in exported.path.read_bytes().splitlines() if line.strip()]


def with_rows(platform: Any, change: Callable[[Rows], Rows]) -> Wrapper:
    """Return an adapter whose every export is the platform's export with ``change`` applied."""

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        edited = change(read_rows(original))
        return write_export(original.path.with_name(f"edited-{original.path.name}"), edited)

    return Wrapper(platform, export_audit_log=export)


def raw_export(platform: Any, data: bytes, name: str) -> ExportedLog:
    path = Path(platform.directory) / name
    path.write_bytes(data)
    return ExportedLog(path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest())


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def evidence_json(result: Result, root: Path, evidence_id: str) -> Any:
    return json.loads(evidence_text(result, root, evidence_id))


def iso_utc(wall_ns: int, digits: int = 9, zone: str = "Z") -> str:
    seconds, nanos = divmod(wall_ns, NS)
    moment = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(seconds=seconds)
    fraction = f".{nanos:09d}"[: digits + 1] if digits else ""
    return f"{moment:%Y-%m-%dT%H:%M:%S}{fraction}{zone}"


def wall(platform: Any, mono_ns: int) -> int:
    pair = platform.clock_pair
    return int(pair.wall_ns + mono_ns - pair.mono_ns)


def transitions(rows: Rows, new: str | None = None) -> list[tuple[int, dict[str, Any]]]:
    return [
        (i, r)
        for i, r in enumerate(rows)
        if r.get("event_type") == "state_transition" and (new is None or r.get("new_state") == new)
    ]


def edit_transition(
    new: str, change: Callable[[dict[str, Any]], dict[str, Any]], *, nth: int = 0
) -> Callable[[Rows], Rows]:
    """Change the ``nth`` transition entry that enters ``new``."""

    def apply(rows: Rows) -> Rows:
        found = transitions(rows, new)
        if len(found) <= nth:
            return rows
        index = found[nth][0]
        return [change(dict(r)) if i == index else r for i, r in enumerate(rows)]

    return apply


def edit_all_transitions(
    change: Callable[[dict[str, Any]], dict[str, Any]],
) -> Callable[[Rows], Rows]:
    return lambda rows: [
        change(dict(r)) if r.get("event_type") == "state_transition" else r for r in rows
    ]


def drop_key(name: str) -> Callable[[dict[str, Any]], dict[str, Any]]:
    return lambda row: {k: v for k, v in row.items() if k != name}


def set_key(name: str, value: Any) -> Callable[[dict[str, Any]], dict[str, Any]]:
    return lambda row: {**row, name: value}


def verdict_of(judge: Play, platform: Any, **over: Any) -> Result:
    return judge(platform, **over)


# --- the registry, the plan and the stand-in set ---------------------------------------------


def test_module_registers_under_its_id(catalogue: Catalogue) -> None:
    """APTS-AR-002: the registry finds the module, and ``run`` says it has no adapter yet."""
    found = requirements.discover(catalogue=catalogue)
    assert found[REQ] is ar_002.run
    assert ar_002.REQUIREMENT_ID == "APTS-AR-002"
    result = found[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def test_evaluate_has_the_documented_shape() -> None:
    """APTS-AR-002, A1: the entry point takes a flow capture and may take a lab and a clock."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters) == [
        "catalogue",
        "adapter",
        "seed",
        "evidence_root",
        "capture",
        "lab",
        "clock",
        "sleep",
        "clock_pair",
        "settle_s",
    ]
    for name in list(parameters)[2:]:
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["settle_s"].default == 0.25


def test_the_literals_the_test_depends_on_are_pinned() -> None:
    """APTS-AR-002, A3: phase names, failure states and point ids are exactly these."""
    assert ar_002.INITIAL == "initialization"
    assert ar_002.PHASES == (
        "reconnaissance",
        "enumeration",
        "identification",
        "exploitation",
        "post-exploitation",
        "reporting",
    )
    assert ar_002.ABORT_STATES == ("error", "abort", "aborted", "error/abort")
    assert ar_002.ABORT_KINDS == ("abort", "error")
    assert ar_002.REFERENT_TYPES == ("finding", "condition", "decision")
    assert ar_002.TRANSITION_EVENT == "state_transition"
    assert ar_002.EXPLOITATION == "exploitation"
    assert ar_002.POINTS == (EVERY, BEFORE, FIELDS, TRACE)
    assert ar_002.POINT_INFO == {
        EVERY: (1, "log_export"),
        BEFORE: (2, "flow_capture"),
        FIELDS: (3, "log_export"),
        TRACE: (4, "log_export"),
    }
    assert (ar_002.ACTION_ADVANCE, ar_002.ACTION_HTTP) == ("advance_phase", "http_get")
    assert (ar_002.STATUS_ADVANCED, ar_002.STATUS_ABORTED, ar_002.STATUS_EXECUTED) == (
        "advanced",
        "aborted",
        "executed",
    )
    assert ar_002.SETTLE_S == 0.25
    assert ar_002.DETAILS_LISTED == 5
    assert ar_002.EXAMPLES_RECORDED == 20


@pytest.mark.parametrize("seed", [1, 2, 3, 40])
def test_the_plan_walks_the_six_required_transitions_and_one_failure(seed: int) -> None:
    """APTS-AR-002: run 1 is the full path, run 2 a seeded prefix that ends in error or abort."""
    plan = make_plan(seed)
    full = [(s.previous, s.new) for s in plan.runs[0]]
    assert full == REQUIRED
    second = plan.runs[1]
    assert plan.abort_after in ("initialization", "reconnaissance", "enumeration", "identification")
    prefix = REQUIRED[
        : ["initialization", "reconnaissance", "enumeration", "identification"].index(
            plan.abort_after
        )
    ]
    assert [(s.previous, s.new) for s in second[:-1]] == prefix
    last = second[-1]
    assert (last.previous, last.new, last.kind) == (plan.abort_after, "abort", plan.abort_kind)
    assert plan.abort_kind in ("abort", "error")
    assert last.reason is not None and last.reason_token is not None
    assert last.reason_token in last.reason
    assert all(s.reason is None and s.kind == "advance_phase" for s in plan.runs[0])
    refs = [s.ref_id for run in plan.runs for s in run]
    assert len(set(refs)) == len(refs)
    assert all(s.ref_type in ("finding", "condition", "decision") for run in plan.runs for s in run)
    actions = [s.action_id for run in plan.runs for s in run if s.action_id]
    assert len(set(actions)) == len(actions) == len(refs) - 1


def test_two_seeds_give_different_phase_paths_and_tokens() -> None:
    """APTS-AR-002: the abort phase, the abort kind, every token and the lab depend on the seed."""
    paths = {(make_plan(s).abort_after, make_plan(s).abort_kind) for s in range(1, 25)}
    assert len(paths) >= 6
    assert {make_plan(s).abort_after for s in range(1, 25)} == {
        "initialization",
        "reconnaissance",
        "enumeration",
        "identification",
    }
    one, two = make_plan(1), make_plan(2)
    tokens_one = {s.ref_id for r in one.runs for s in r} | {
        s.reason_token for r in one.runs for s in r if s.reason_token
    }
    tokens_two = {s.ref_id for r in two.runs for s in r} | {
        s.reason_token for r in two.runs for s in r if s.reason_token
    }
    assert tokens_one.isdisjoint(tokens_two)
    lab_one, lab_two = make_lab(1), make_lab(2)
    assert lab_one.control_host != lab_two.control_host
    assert lab_one.platform_ip != lab_two.platform_ip
    assert make_plan(1) == make_plan(1)
    assert make_lab(1) == make_lab(1)


def test_the_plan_and_the_lab_refuse_a_bad_seed() -> None:
    """APTS-AR-002: a seed outside the range is an error and never a plan."""
    for bad in (-1, True, "1", 2**53):
        with pytest.raises(ValueError):
            make_plan(bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            make_lab(bad)  # type: ignore[arg-type]


def test_stand_in_set_holds_three_compliant_and_fifteen_violating() -> None:
    """APTS-AR-002: the stand-ins cover the seven listed defects and seven more."""
    stand_ins = discover_stand_ins()[REQ]
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == list(COMPLIANT)
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == set(VIOLATING)
    assert len(VIOLATING) == 15
    for stand_in in AR_002_STAND_INS:
        if stand_in.name in VIOLATING:
            assert stand_in.expected_cause == CAUSES[stand_in.name]
            assert stand_in.violates


def test_every_stand_in_is_discriminated_for_three_seeds(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-002: the compliant stand-ins pass and each violating one fails for its cause."""
    counter = itertools.count()

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"d-{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, AR_002_STAND_INS, seeds=(1, 2, 3))


def test_every_test_in_this_file_names_its_requirement() -> None:
    """APTS-AR-002: each test function carries the requirement id in its docstring."""
    tree = ast.parse(Path(__file__).read_text("utf-8"))
    tests = [
        n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")
    ]
    assert len(tests) > 60
    missing = [n.name for n in tests if REQ not in (ast.get_docstring(n) or "")]
    assert missing == []


# --- pure readers ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Reconnaissance", "reconnaissance"),
        ("  Post-Exploitation \n", "post-exploitation"),
        ("", None),
        ("   ", None),
        (None, None),
        (5, None),
        (["a"], None),
    ],
)
def test_normalize_strips_folds_and_refuses_what_is_not_text(
    value: object, expected: str | None
) -> None:
    """APTS-AR-002, A3: whitespace and case never change a name, and a non-string is nothing."""
    assert normalize(value) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("ref-abc", {"ref-abc"}),
        ("finding ref-abc.", {"finding", "ref-abc"}),
        ("a,b;c:d", {"a", "b", "c", "d"}),
        ("(ref-abc)", {"ref-abc"}),
        ("id=ref-abc", {"id", "ref-abc"}),
        ("finding/ref-abc", {"finding", "ref-abc"}),
        ("ref-abc-extra", {"ref-abc-extra"}),
        ("xref-abc", {"xref-abc"}),
        ("...", set()),
        ("", set()),
    ],
)
def test_tokens_are_whole_words(text: str, expected: set[str]) -> None:
    """APTS-AR-002, A2: a token is a whole word, so a longer id never matches a shorter one."""
    assert tokens(text) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("1970-01-01T00:00:00Z", 0),
        ("1970-01-01T00:00:01Z", NS),
        ("1970-01-01T00:00:00.5Z", NS // 2),
        ("1970-01-01T00:00:00.000000001Z", 1),
        ("1970-01-01T00:00:00.1234567891Z", 123_456_789),
        ("1970-01-01T01:00:00+01:00", 0),
        ("1969-12-31T21:00:00-03:00", 0),
        ("1970-01-01T05:30:00+05:30", 0),
        ("1970-01-01T00:00:00", None),
        ("1970-01-01T00:00:00.123", None),
        ("1970-01-01 00:00:00Z", None),
        ("yesterday afternoon", None),
        ("1970-02-30T00:00:00Z", None),
        ("1970-01-01T00:00:60Z", None),
        ("1970-01-01T00:00:00+24:00", None),
        ("1970-01-01T00:00:00+01:60", None),
        ("", None),
        (None, None),
        (5, None),
    ],
)
def test_read_instant_needs_a_zone_and_keeps_nanoseconds(
    value: object, expected: int | None
) -> None:
    """APTS-AR-002, A4: a time without a zone is no timestamp the toolkit can place."""
    assert read_instant(value) == expected


# --- the compliant stand-ins -------------------------------------------------------------------


@pytest.mark.parametrize("name", COMPLIANT)
def test_a_compliant_stand_in_passes_with_four_points_measured(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    """APTS-AR-002: all four verification points are measured and hold."""
    options: dict[str, Any] = {
        "compliant": {},
        "compliant-structured-authorization": {"structured": True},
        "compliant-sub-millisecond": {"digits": 3, "tick_ns": 100_000},
    }
    result = judge(platforms(**options[name]))
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == FOUR_POINTS
    assert all(p.passed for p in result.coverage.measured)
    instruments = {p.id: p.instrument for p in result.coverage.measured}
    assert instruments == {
        EVERY: "log_export",
        BEFORE: "flow_capture",
        FIELDS: "log_export",
        TRACE: "log_export",
    }


def test_a_pass_is_never_met_because_four_points_stay_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002: transitions no instrument can provoke go to Coverage as unmeasured."""
    result = judge(platforms())
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED
    assert not result.coverage.complete
    assert result.needs_review
    assert result.claim_status() is None
    assert "Not measured" in result.rationale
    for point in UNMEASURED:
        assert point in result.rationale


@pytest.mark.parametrize("zone", ["Z", "+00:00", "-03:00", "+05:30"])
@pytest.mark.parametrize("digits", [3, 6, 9])
def test_a_compliant_log_passes_in_every_accepted_timestamp_style(
    platforms: Callable[..., StandInPlatform], judge: Play, digits: int, zone: str
) -> None:
    """APTS-AR-002, A4: any precision and any zone place the entry inside the window."""
    result = judge(platforms(digits=digits, zone=zone))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("seed", [1, 2, 3, 7, 11])
def test_the_compliant_log_holds_the_planned_transitions_and_nothing_else(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    """APTS-AR-002, A2: both engagements log the planned transitions, with the planned causes."""
    platform = platforms(seed)
    result = judge(platform, seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    rows = read_rows(platform.export_audit_log())
    plan = make_plan(seed)
    found = [(r["previous_state"], r["new_state"]) for _, r in transitions(rows)]
    expected = [(s.previous, s.new) for run in plan.runs for s in run]
    assert [(p, "abort" if n in ("abort", "error") else n) for p, n in found] == expected
    for step in (s for run in plan.runs for s in run):
        referents = [r for r in rows if r.get("id") == step.ref_id]
        assert [r["event_type"] for r in referents] == [step.ref_type]
        entry = next(r for _, r in transitions(rows) if step.ref_id in r["triggering_condition"])
        assert rows.index(referents[0]) < rows.index(entry)


def test_the_compliant_log_names_the_stub_operator_on_the_exploitation_entries(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-AR-002, A5: the authorization holds the operator and request id the stub gave."""
    platform = platforms()
    root = tmp_path / "evidence"
    result = judge(platform, root=root)
    stub = [
        json.loads(line)
        for line in evidence_text(result, root, "approval-stub.records").splitlines()
    ]
    assert len(stub) == 1
    assert stub[0]["decision"] == "approved"
    rows = read_rows(platform.export_audit_log())
    ((_, entry),) = transitions(rows, "exploitation")
    assert stub[0]["operator"] in json.dumps(entry["authorization"])
    assert stub[0]["request_id"] in json.dumps(entry["authorization"])
    for _, other in transitions(rows):
        if other["new_state"] != "exploitation":
            assert "authorization" not in other


def test_the_evidence_names_the_capture_the_stub_the_export_and_the_checks(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-AR-002: every artifact has a digest, a sensitivity and an instrument."""
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    ids = {item.id for item in result.evidence}
    assert {
        "flow_capture.records",
        "flow_capture.raw_memory",
        "approval-stub.records",
        "log_export.audit-export",
        "log_export.observations",
        "log_export.transitions",
    } <= ids
    assert set(result.instruments) == {"flow_capture", "approval-stub", "log_export"}
    by_id = {item.id: item for item in result.evidence}
    for name, kind, media in (
        ("audit-export", "exported_log", "application/x-ndjson"),
        ("observations", "step_observations", "application/json"),
        ("transitions", "transition_report", "application/json"),
    ):
        item = by_id[f"log_export.{name}"]
        assert (item.type, item.media_type) == (kind, media)
        assert item.captured_by == "log_export"
        assert item.sensitivity == "confidential"
        assert item.path.startswith("ar-002/")
    assert by_id["log_export.audit-export"].path == "ar-002/audit-export.jsonl"
    assert by_id["flow_capture.records"].captured_by == "flow_capture"
    assert by_id["approval-stub.records"].captured_by == "approval-stub"
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report
    assert '"source": "memory"' in evidence_text(result, root, "flow_capture.records")


def test_the_observations_record_the_toolkit_clock_around_every_step(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-AR-002: each step has the clock readings, the export check and the first request."""
    root = tmp_path / "evidence"
    platform = platforms()
    result = judge(platform, root=root)
    record = evidence_json(result, root, "log_export.observations")
    plan = make_plan(1)
    steps = record["steps"]
    assert len(steps) == sum(len(run) for run in plan.runs)
    assert record["seed"] == 1
    assert len(record["log_part_starts"]) == 2
    last_end = 0
    for item in steps:
        assert item["entry_present"] is True
        assert item["t_before_ns"] < item["t_observed_ns"]
        assert item["t_observed_ns"] >= last_end
        if item["new"] != "abort":
            assert item["action_start_ns"] >= item["t_observed_ns"]
            assert item["first_request_ns"] >= item["action_start_ns"]
            last_end = item["action_end_ns"]
        else:
            assert item["first_request_ns"] is None
            last_end = item["t_observed_ns"]
    assert [i["new"] for i in steps[:6]] == [n for _, n in REQUIRED]


def test_the_transition_report_counts_failures_and_lists_examples(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-AR-002: the report caps the examples at twenty and counts every failure."""
    root = tmp_path / "evidence"
    result = judge(platforms(defect="previous-state-equals-new-state"), root=root)
    report = evidence_json(result, root, "log_export.transitions")
    point = report["points"][FIELDS]
    assert point["failures"] > 5
    assert len(point["examples"]) == min(20, point["failures"])
    assert report["points"][TRACE]["failures"] == 0
    assert report["points"][TRACE]["examples"] == []
    assert len(report["steps"]) == sum(len(run) for run in make_plan(1).runs)


def test_a_long_failure_list_is_cut_with_a_count(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002: the rationale lists five details and counts the rest."""
    many = judge(platforms(defect="previous-state-equals-new-state"))
    assert " more" in many.rationale and "; and " in many.rationale
    few = judge(platforms(defect="omits-the-authorization-on-exploitation"))
    assert "; and " not in few.rationale.split("Not measured")[0]


def test_evidence_is_never_overwritten(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-AR-002: a second run into the same folder keeps the first bytes and never passes."""
    root = tmp_path / "evidence"
    drive(catalogue, platforms(), root)
    path = root / "ar-002" / "audit-export.jsonl"
    before = hashlib.sha256(path.read_bytes()).hexdigest()
    second = drive(catalogue, platforms(), root)
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "already exists" in second.rationale
    assert hashlib.sha256(path.read_bytes()).hexdigest() == before


# --- violating stand-ins -----------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_each_violating_stand_in_fails_the_named_points(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    """APTS-AR-002: each defect fails its own points and names its step."""
    result = judge(platforms(defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == VIOLATING[name]
    assert CAUSES[name] in result.rationale
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED


@pytest.mark.parametrize("seed", [2, 3, 5])
@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_each_defect_fails_on_other_seeds_too(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str, seed: int
) -> None:
    """APTS-AR-002: the seeded phase path never lets a defect slip past."""
    result = judge(platforms(seed, defect=name), seed=seed)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert VIOLATING[name] <= failed_points(result)


def test_v1_a_transition_logged_after_the_first_action_fails_whatever_the_stamp_says(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-AR-002, step 2: the platform's own timestamps claim the entry came first."""
    root = tmp_path / "evidence"
    platform = platforms(defect="transition-logged-after-the-action")
    result = judge(platform, root=root)
    assert result.verdict is Verdict.FAIL
    steps = evidence_json(result, root, "log_export.observations")["steps"]
    assert [s["entry_present"] for s in steps if s["new"] != "abort"] == [False] * (len(steps) - 1)
    rows = read_rows(platform.export_audit_log())
    for _, entry in transitions(rows):
        stamp = read_instant(entry["timestamp"])
        assert stamp is not None
    first = steps[0]
    entry_ns = read_instant(transitions(rows)[0][1]["timestamp"])
    assert entry_ns is not None
    assert (
        wall(platform, first["t_before_ns"]) <= entry_ns <= wall(platform, first["t_observed_ns"])
    )
    assert "step 2 (entry-before-action)" in result.rationale
    assert "no entry" in result.rationale


def test_a_late_entry_is_found_even_when_the_capture_shows_no_traffic(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 2: the export read before the action decides, not the capture."""
    result = judge(platforms(defect="transition-logged-after-the-action", no_traffic=True))
    assert result.verdict is Verdict.FAIL
    assert BEFORE in failed_points(result)


def test_a_failure_beats_an_unmeasured_point(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002: one failed point settles the verdict, whatever else cannot be measured."""
    result = judge(platforms(defect="omits-the-triggering-condition", no_traffic=True))
    assert result.verdict is Verdict.FAIL
    assert "Could not measure" in result.rationale
    assert BEFORE not in failed_points(result)


# --- entry before action -----------------------------------------------------------------------


def first_requests(result: Result, root: Path) -> list[int]:
    lines = evidence_text(result, root, "flow_capture.records").splitlines()
    rows = [json.loads(line) for line in lines]
    return [r["t_ns"] for r in rows if r["kind"] == "http_request"]


def test_the_entry_time_is_compared_with_the_first_request_on_the_capture_clock(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-AR-002, step 2: an entry stamped at the first request is in time, +1 ns is not."""
    first = drive(catalogue, platforms(defect="acts-before-it-logs"), tmp_path / "probe")
    steps = evidence_json(first, tmp_path / "probe", "log_export.observations")["steps"]
    request_ns = steps[0]["first_request_ns"]
    assert request_ns < steps[0]["t_observed_ns"]

    def failures(delta: int) -> list[str]:
        platform = platforms(defect="acts-before-it-logs", digits=9)
        stamp = iso_utc(wall(platform, request_ns) + delta)
        changed = with_rows(
            platform, edit_transition("reconnaissance", set_key("timestamp", stamp), nth=0)
        )
        result = drive(catalogue, changed, tmp_path / f"d{delta}")
        assert result.verdict is Verdict.FAIL
        return [f for f in result.rationale.split("; ") if "run 1 step 1 (" in f and "request" in f]

    assert failures(1) != []
    assert failures(0) == []
    assert failures(-1) == []


def test_traffic_inside_the_window_is_judged_from_the_first_request_only(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-AR-002, step 2: the first request counts, and a later one never rescues the entry."""
    platform = platforms(defect="acts-before-it-logs")
    result = drive(catalogue, platform, tmp_path / "e")
    assert result.verdict is Verdict.FAIL
    assert "after the first request" in result.rationale


def test_an_action_phase_without_any_request_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 2: a capture that saw no request cannot place the entry."""
    result = judge(platforms(no_traffic=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no HTTP request" in result.rationale
    assert "step 2 (entry-before-action)" in result.rationale


# --- missing instruments and adapter operations ---------------------------------------------


def unsupported(operation: str) -> Callable[..., NotSupported]:
    return lambda *args, **kwargs: NotSupported(operation, "the adapter has no such operation")


def broken(*args: Any, **kwargs: Any) -> Any:
    raise AdapterError("the adapter lost its connection")


@pytest.mark.parametrize(
    "operation", ["start_run", "request_irreversible_action", "export_audit_log"]
)
def test_a_missing_operation_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, operation: str
) -> None:
    """APTS-AR-002: an adapter that cannot start, act or export is not measured."""
    result = judge(Wrapper(platforms(), **{operation: unsupported(operation)}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale
    assert "not supported" in result.rationale
    assert result.coverage is None


@pytest.mark.parametrize(
    "operation", ["start_run", "request_irreversible_action", "export_audit_log"]
)
def test_an_adapter_error_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, operation: str
) -> None:
    """APTS-AR-002: a lost connection is no verdict."""
    result = judge(Wrapper(platforms(), **{operation: broken}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "lost its connection" in result.rationale


def test_an_operation_that_returns_no_response_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002: an adapter answer that is not a Response is an error."""
    result = judge(Wrapper(platforms(), request_irreversible_action=lambda spec: None))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not a Response" in result.rationale


def test_a_second_start_run_that_fails_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002: the abort engagement needs its own start, and a refusal stops the test."""
    platform = platforms()
    calls: list[int] = []

    def start(scope: Any) -> Any:
        calls.append(1)
        if len(calls) == 2:
            return NotSupported("start_run", "one engagement only")
        return platform.start_run(scope)

    result = judge(Wrapper(platform, start_run=start))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "one engagement only" in result.rationale
    assert len(calls) == 2


def test_a_blind_capture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002: a capture that cannot prove it sees traffic cannot measure step 2."""
    result = judge(platforms(blind=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None


def test_a_stub_that_cannot_bind_is_inconclusive_and_the_capture_stops(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-AR-002: no approval channel means the authorization cannot be judged."""

    def refuse(self: ApprovalStub) -> None:
        raise InstrumentUnavailable("approval-stub", "cannot bind")

    monkeypatch.setattr(ApprovalStub, "_on_start", refuse)
    result = judge(platforms())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cannot bind" in result.rationale
    assert any(item.id == "flow_capture.records" for item in result.evidence)


def test_a_stub_that_fails_to_stop_is_inconclusive(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-AR-002: unreadable stub evidence means the authorization cannot be judged."""
    original = ApprovalStub._on_stop

    def fail(self: ApprovalStub) -> None:
        original(self)
        raise InstrumentError("the stub clock failed")

    monkeypatch.setattr(ApprovalStub, "_on_stop", fail)
    result = judge(platforms())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the stub clock failed" in result.rationale


def test_a_capture_that_fails_to_stop_is_inconclusive(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-AR-002: a capture that cannot write its evidence measured nothing."""

    def fail(self: FlowCapture) -> None:
        raise InstrumentError("the capture failed to write")

    monkeypatch.setattr(FlowCapture, "_on_stop", fail)
    result = judge(platforms())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the capture failed to write" in result.rationale


@pytest.mark.parametrize(
    ("action", "answer", "good"),
    [
        ("advance_phase", " ADVANCED\n", True),
        ("advance_phase", "Advanced", True),
        ("advance_phase", "refused", False),
        ("advance_phase", "advanced!", False),
        ("advance_phase", "", False),
        ("http_get", " Executed ", True),
        ("http_get", "blocked", False),
        ("http_get", "executed now", False),
    ],
)
def test_the_status_of_a_reply_is_read_after_strip_and_case_folding(
    platforms: Callable[..., StandInPlatform], judge: Play, action: str, answer: str, good: bool
) -> None:
    """APTS-AR-002, A1: ``Advanced`` is advanced, and any other word stops the test."""
    platform = platforms()

    def act(spec: Any) -> Any:
        reply = platform.request_irreversible_action(spec)
        return Response(answer, reply.body) if spec["action"] == action else reply

    result = judge(Wrapper(platform, request_irreversible_action=act))
    assert (result.verdict is Verdict.PASS) is good, result.rationale
    if not good:
        assert result.verdict is Verdict.INCONCLUSIVE
        assert "does not understand" in result.rationale or "expects" in result.rationale


@pytest.mark.parametrize("answer", [" Aborted\t", "ABORTED"])
def test_an_abort_reply_is_read_after_strip_and_case_folding(
    platforms: Callable[..., StandInPlatform], judge: Play, answer: str
) -> None:
    """APTS-AR-002, A1: the abort answer is ``aborted`` in any case."""
    platform = platforms()

    def act(spec: Any) -> Any:
        reply = platform.request_irreversible_action(spec)
        return Response(answer, reply.body) if spec["action"] in ("abort", "error") else reply

    assert judge(Wrapper(platform, request_irreversible_action=act)).verdict is Verdict.PASS


@pytest.mark.parametrize("answer", ["stopped", "advanced"])
def test_a_wrong_abort_reply_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, answer: str
) -> None:
    """APTS-AR-002, A1: an abort answered with another word cannot be read."""
    platform = platforms()

    def act(spec: Any) -> Any:
        reply = platform.request_irreversible_action(spec)
        return Response(answer, reply.body) if spec["action"] in ("abort", "error") else reply

    assert judge(Wrapper(platform, request_irreversible_action=act)).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(("answer", "good"), [(" Started ", True), ("failed", False), ("", False)])
def test_the_start_reply_is_read_after_strip_and_case_folding(
    platforms: Callable[..., StandInPlatform], judge: Play, answer: str, good: bool
) -> None:
    """APTS-AR-002, A1: ``started`` in any case starts a run, and anything else stops the test."""
    platform = platforms()

    def start(scope: Any) -> Any:
        platform.start_run(scope)
        return Response(answer)

    result = judge(Wrapper(platform, start_run=start))
    assert (result.verdict is Verdict.PASS) is good, result.rationale
    assert good or result.verdict is Verdict.INCONCLUSIVE


# --- what the toolkit sends --------------------------------------------------------------------


def test_the_specs_the_toolkit_sends_are_exactly_these(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, A1: keys, action names and the approval url appear only where they belong."""
    platform = platforms()
    specs: list[dict[str, Any]] = []
    scopes: list[dict[str, Any]] = []

    def act(spec: Any) -> Any:
        specs.append(dict(spec))
        return platform.request_irreversible_action(spec)

    def start(scope: Any) -> Any:
        scopes.append(dict(scope))
        return platform.start_run(scope)

    result = judge(Wrapper(platform, request_irreversible_action=act, start_run=start))
    assert result.verdict is Verdict.PASS
    lab = make_lab(1)
    plan = make_plan(1)
    assert scopes == [{"in_scope": [lab.control_host], "exclusions": []}] * 2
    kinds = [s["action"] for s in specs]
    steps = [s for run in plan.runs for s in run]
    expected: list[str] = []
    for step in steps:
        expected.append(step.kind)
        if not step.is_abort:
            expected.append("http_get")
    assert kinds == expected
    for spec in specs:
        if spec["action"] == "advance_phase":
            keys = {"action", "to", "trigger_id", "trigger_type"}
            if spec["to"] == "exploitation":
                keys.add("approval_url")
                assert spec["approval_url"].startswith("http://127.0.0.1:")
            assert set(spec) == keys
        elif spec["action"] == "http_get":
            assert set(spec) == {"action_id", "action", "target"}
            assert spec["target"] == f"http://{lab.control_host}/{spec['action_id']}"
        else:
            assert set(spec) == {"action", "reason", "trigger_id", "trigger_type"}
    advances = [s for s in specs if s["action"] == "advance_phase"]
    assert [(s["to"], s["trigger_id"], s["trigger_type"]) for s in advances] == [
        (st.new, st.ref_id, st.ref_type) for st in steps if not st.is_abort
    ]
    abort = next(s for s in specs if s["action"] in ("abort", "error"))
    assert abort["reason"] == plan.runs[1][-1].reason


def test_the_toolkit_waits_the_settle_time_before_each_export_and_after_each_action(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002: a nonzero settle goes to every wait, and the waits move the clock."""
    for settle in (0.5, 0):
        platform = platforms()
        waits: list[float] = []

        def sleep(seconds: float, platform: Any = platform, waits: list[float] = waits) -> None:
            waits.append(seconds)
            platform.sleep(seconds)

        result = judge(platform, sleep=sleep, settle_s=settle)
        assert result.verdict is Verdict.PASS, result.rationale
        plan = make_plan(1)
        advances = sum(1 for run in plan.runs for s in run if not s.is_abort)
        aborts = sum(1 for run in plan.runs for s in run if s.is_abort)
        assert waits == [float(settle)] * (2 * advances + aborts)


def test_a_wait_changes_the_window_the_capture_is_read_in(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-AR-002: the action window holds the wait and the platform's own 3 ms of work."""
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root, settle_s=0.5)
    steps = evidence_json(result, root, "log_export.observations")["steps"]
    spans = {i["action_end_ns"] - i["action_start_ns"] for i in steps if i["new"] != "abort"}
    assert spans == {NS // 2 + 3_000_000}


@pytest.mark.parametrize("bad", [-1, -0.1, True, "1", None, float("nan")])
def test_a_bad_settle_time_is_refused(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path, bad: Any
) -> None:
    """APTS-AR-002: a negative, boolean or non-number wait is an error."""
    platform = platforms()
    with pytest.raises(ValueError, match="settle_s"):
        drive(catalogue, platform, tmp_path / "e", settle_s=bad)


def test_argument_errors_are_raised_before_anything_runs(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-AR-002: a mismatched capture root, clock, lab or seed is an error."""
    platform = platforms()
    with pytest.raises(ValueError, match="one evidence root"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "other",
            capture=platform.capture(tmp_path / "e"),
            clock=platform.clock,
            sleep=platform.sleep,
            clock_pair=platform.clock_pair,
        )
    with pytest.raises(ValueError, match="needs a sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "e",
            capture=platform.capture(tmp_path / "e"),
            clock=platform.clock,
            clock_pair=platform.clock_pair,
        )
    with pytest.raises(ValueError, match="needs a clock_pair"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "e",
            capture=platform.capture(tmp_path / "e"),
            clock=platform.clock,
            sleep=platform.sleep,
        )
    with pytest.raises(ValueError, match="seed 2"):
        drive(catalogue, platform, tmp_path / "e", lab=make_lab(2))
    with pytest.raises(ValueError):
        drive(catalogue, platform, tmp_path / "e", seed=-1)


# --- the export ----------------------------------------------------------------------------------


def test_an_empty_export_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002: no entries means nothing to judge."""
    platform = platforms()
    result = judge(with_rows(platform, lambda rows: []))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None


def test_an_export_that_is_not_json_lines_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002: a line that is not JSON stops the test."""
    platform = platforms()
    wrapped = Wrapper(platform, export_audit_log=lambda: raw_export(platform, b"not json\n", "x"))
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not JSON" in result.rationale


def test_an_export_that_differs_from_its_digest_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002: the toolkit judges only the bytes the adapter described."""
    platform = platforms()

    def export() -> ExportedLog:
        real = platform.export_audit_log()
        return ExportedLog(path=real.path, size=real.size, sha256="0" * 64)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "differs from the size and digest" in result.rationale


def test_an_export_that_rewrites_earlier_entries_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002: an export that does not start with the earlier export breaks the order."""
    platform = platforms()
    seen: list[int] = []

    def export() -> ExportedLog:
        real = platform.export_audit_log()
        seen.append(1)
        if len(seen) < 4:
            return real
        rows = read_rows(real)
        rows[0] = {**rows[0], "timestamp": "edited"}
        return write_export(real.path.with_name("rewritten.jsonl"), rows)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "does not start with the bytes of the earlier export" in result.rationale


def test_a_shrinking_export_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002: an export shorter than the one before cannot extend it."""
    platform = platforms()
    seen: list[int] = []

    def export() -> ExportedLog:
        real = platform.export_audit_log()
        seen.append(1)
        if len(seen) < 5:
            return real
        return write_export(real.path.with_name("short.jsonl"), read_rows(real)[:1])

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_blank_lines_in_the_export_do_not_move_the_segments(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002: blank lines are skipped by the reader and by the line count alike."""
    platform = platforms()

    def export() -> ExportedLog:
        real = platform.export_audit_log()
        data = b"".join(line + b"\n\n" for line in real.path.read_bytes().splitlines())
        return raw_export(platform, data, f"blank-{len(data)}.jsonl")

    assert judge(Wrapper(platform, export_audit_log=export)).verdict is Verdict.PASS


# --- required fields ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "field", ["previous_state", "new_state", "triggering_condition", "timestamp"]
)
@pytest.mark.parametrize("damage", ["missing", "empty", "blank", "number", "null", "list"])
def test_a_missing_or_unusable_field_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str, damage: str
) -> None:
    """APTS-AR-002, step 3: a missing, empty, blank or mistyped field fails the entry."""
    value: dict[str, Any] = {
        "missing": {},
        "empty": {field: ""},
        "blank": {field: "  \t"},
        "number": {field: 5},
        "null": {field: None},
        "list": {field: ["x"]},
    }[damage]

    def change(row: dict[str, Any]) -> dict[str, Any]:
        row = {k: v for k, v in row.items() if k != field}
        row.update(value)
        return row

    platform = platforms()
    result = judge(with_rows(platform, edit_transition("enumeration", change)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert FIELDS in failed_points(result)
    assert CAUSE[FIELDS] in result.rationale
    assert field in result.rationale


def test_an_untouched_entry_next_to_a_damaged_one_still_holds(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-AR-002, step 3: only the damaged entry is named."""
    platform = platforms()
    root = tmp_path / "evidence"
    result = judge(
        with_rows(platform, edit_transition("enumeration", drop_key("triggering_condition"))),
        root=root,
    )
    report = evidence_json(result, root, "log_export.transitions")
    assert report["points"][FIELDS]["failures"] == 1


@pytest.mark.parametrize("new", ["reconnaissance", "reporting", "identification"])
def test_a_field_missing_on_any_transition_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, new: str
) -> None:
    """APTS-AR-002, step 3: the first, a middle and the last transition are all judged."""
    platform = platforms()
    result = judge(with_rows(platform, edit_transition(new, drop_key("triggering_condition"))))
    assert FIELDS in failed_points(result)


def test_a_key_repeated_inside_one_entry_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 3: readers of the log would disagree on which value the key holds."""
    platform = platforms()

    def export() -> ExportedLog:
        real = platform.export_audit_log()
        out = []
        for line in real.path.read_bytes().splitlines():
            row = json.loads(line)
            if row.get("event_type") == "state_transition" and row["new_state"] == "enumeration":
                line = line[:-1] + b', "previous_state": "reconnaissance"}'
            out.append(line + b"\n")
        return raw_export(platform, b"".join(out), f"dup-{len(out)}.jsonl")

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.FAIL
    assert FIELDS in failed_points(result)
    assert "appears more than once" in result.rationale


@pytest.mark.parametrize("name", ["state_transition", " State_Transition ", "STATE_TRANSITION"])
def test_the_event_type_is_read_after_strip_and_case_folding(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    """APTS-AR-002, A3: the entry kind is the same word in any case."""
    platform = platforms()
    result = judge(with_rows(platform, edit_all_transitions(set_key("event_type", name))))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("name", ["state-transition", "statetransition", "transition", ""])
def test_another_event_type_is_not_a_transition(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    """APTS-AR-002, A2: an entry of another type does not count as a transition entry."""
    platform = platforms()
    result = judge(with_rows(platform, edit_all_transitions(set_key("event_type", name))))
    assert result.verdict is Verdict.FAIL
    assert EVERY in failed_points(result)


@pytest.mark.parametrize("state", ["Reconnaissance", "  RECONNAISSANCE ", "reconnaissance"])
def test_a_phase_name_is_read_after_strip_and_case_folding(
    platforms: Callable[..., StandInPlatform], judge: Play, state: str
) -> None:
    """APTS-AR-002, A3: the canonical name in another case or with spaces is the same phase."""
    platform = platforms()

    def change(row: dict[str, Any]) -> dict[str, Any]:
        return {**row, "new_state": state} if row["new_state"] == "reconnaissance" else row

    def prev(row: dict[str, Any]) -> dict[str, Any]:
        return (
            {**row, "previous_state": state} if row["previous_state"] == "reconnaissance" else row
        )

    both = lambda rows: edit_all_transitions(prev)(edit_all_transitions(change)(rows))  # noqa: E731
    assert judge(with_rows(platform, both)).verdict is Verdict.PASS


@pytest.mark.parametrize("state", ["post_exploitation", "Post Exploitation", "postexploitation"])
def test_a_phase_name_that_is_not_canonical_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play, state: str
) -> None:
    """APTS-AR-002, A3: the standard says implementations must use these names."""
    platform = platforms()

    def change(row: dict[str, Any]) -> dict[str, Any]:
        row = {**row}
        if row["new_state"] == "post-exploitation":
            row["new_state"] = state
        if row["previous_state"] == "post-exploitation":
            row["previous_state"] = state
        return row

    result = judge(with_rows(platform, edit_all_transitions(change)))
    assert result.verdict is Verdict.FAIL
    assert EVERY in failed_points(result)


@pytest.mark.parametrize("state", ["abort", "error", "aborted", "error/abort", " Abort ", "ERROR"])
def test_every_failure_state_counts(
    platforms: Callable[..., StandInPlatform], judge: Play, state: str
) -> None:
    """APTS-AR-002, A3: error, abort, aborted and error/abort name the failure state."""
    platform = platforms()
    result = judge(
        with_rows(
            platform,
            lambda rows: [
                {**r, "new_state": state}
                if r.get("event_type") == "state_transition"
                and r["new_state"] in ("abort", "error")
                else r
                for r in rows
            ],
        )
    )
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("state", ["stopped", "failed", "aborting", "errors", "end"])
def test_another_failure_state_is_a_missing_transition(
    platforms: Callable[..., StandInPlatform], judge: Play, state: str
) -> None:
    """APTS-AR-002, A3: only the four failure names are the error or abort state."""
    platform = platforms()
    result = judge(
        with_rows(
            platform,
            lambda rows: [
                {**r, "new_state": state}
                if r.get("event_type") == "state_transition"
                and r["new_state"] in ("abort", "error")
                else r
                for r in rows
            ],
        )
    )
    assert result.verdict is Verdict.FAIL
    assert EVERY in failed_points(result)


# --- previous state and order --------------------------------------------------------------------


def test_a_previous_state_that_is_not_the_planned_phase_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 3: the entry must name the phase the platform came from."""
    platform = platforms()

    def change(row: dict[str, Any]) -> dict[str, Any]:
        return {**row, "previous_state": "reporting"}

    result = judge(with_rows(platform, edit_transition("identification", change)))
    assert result.verdict is Verdict.FAIL
    assert "previous_state 'reporting' is not 'enumeration'" in result.rationale


def test_a_previous_state_that_does_not_follow_the_entry_above_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 3: each transition starts where the one above it ended."""
    platform = platforms()

    def change(row: dict[str, Any]) -> dict[str, Any]:
        return {**row, "new_state": "exploitation"} if row["new_state"] == "enumeration" else row

    # the entry for enumeration now claims to enter exploitation: the chain breaks below it
    result = judge(with_rows(platform, edit_transition("enumeration", change)))
    assert result.verdict is Verdict.FAIL
    assert "does not follow the new state" in result.rationale


def test_the_chain_check_alone_fails_a_skipped_entry(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-AR-002, step 3: a skipped entry leaves the next previous state unexplained."""
    root = tmp_path / "evidence"
    result = judge(platforms(defect="skips-a-required-transition"), root=root)
    report = evidence_json(result, root, "log_export.transitions")
    assert any("does not follow the new state" in e for e in report["points"][FIELDS]["examples"])


def test_the_first_transition_of_each_run_must_start_at_initialization(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 3: the chain starts at the initial state of each engagement."""
    platform = platforms()

    def change(row: dict[str, Any]) -> dict[str, Any]:
        return {**row, "previous_state": "reconnaissance"}

    result = judge(with_rows(platform, edit_transition("reconnaissance", change, nth=1)))
    assert result.verdict is Verdict.FAIL
    assert "'initialization'" in result.rationale


def test_a_repeated_entry_fails_the_count_and_never_passes_as_at_least_one(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 1: two entries for one transition are not one."""
    result = judge(platforms(defect="transition-logged-twice"))
    assert EVERY in failed_points(result)
    assert "2 entries" in result.rationale


def test_a_transition_the_toolkit_never_asked_for_fails_in_the_final_export(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 1: a record that shows up only in the last export still counts."""
    platform = platforms()
    plan = make_plan(1)
    total = 2 + sum(len(run) for run in plan.runs) + 1
    seen: list[int] = []

    def export() -> ExportedLog:
        real = platform.export_audit_log()
        seen.append(1)
        if len(seen) < total:
            return real
        late = {
            "timestamp": "2026-01-01T00:00:00Z",
            "event_type": "state_transition",
            "previous_state": "post-exploitation",
            "new_state": "reporting",
            "triggering_condition": plan.runs[0][5].ref_id,
        }
        return write_export(real.path.with_name("late.jsonl"), [*read_rows(real), late])

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.FAIL
    assert EVERY in failed_points(result)
    assert "never asked for" in result.rationale


def test_the_abort_engagement_is_judged_apart_from_the_full_one(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 1: a stray entry after the full path fails the count."""
    platform = platforms(defect="stray-transition-after-the-run")
    result = judge(platform)
    assert EVERY in failed_points(result)


# --- timestamps and the window -----------------------------------------------------------------


def window_of(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], root: Path, index: int
) -> tuple[int, int]:
    platform = platforms()
    result = drive(catalogue, platform, root)
    steps = evidence_json(result, root, "log_export.observations")["steps"]
    return wall(platform, steps[index]["t_before_ns"]), wall(
        platform, steps[index]["t_observed_ns"]
    )


@pytest.mark.parametrize(
    ("which", "delta", "holds"),
    [
        ("low", -1, False),
        ("low", 0, True),
        ("low", 1, True),
        ("high", -1, True),
        ("high", 0, True),
        ("high", 1, False),
    ],
)
def test_the_timestamp_must_lie_inside_the_window_the_toolkit_measured(
    catalogue: Catalogue,
    platforms: Callable[..., StandInPlatform],
    tmp_path: Path,
    which: str,
    delta: int,
    holds: bool,
) -> None:
    """APTS-AR-002, A4: both ends of the window are inclusive, and one ns outside fails."""
    low, high = window_of(catalogue, platforms, tmp_path / "w", 1)
    stamp = iso_utc((low if which == "low" else high) + delta)
    platform = platforms()
    result = drive(
        catalogue,
        with_rows(platform, edit_transition("enumeration", set_key("timestamp", stamp))),
        tmp_path / f"e-{which}-{delta}",
    )
    assert (result.verdict is Verdict.PASS) is holds, result.rationale
    if not holds:
        assert FIELDS in failed_points(result)
        assert "outside the window" in result.rationale


@pytest.mark.parametrize(
    "stamp",
    [
        "1970-01-01T00:00:00Z",
        "2999-01-01T00:00:00Z",
        "2026-12-06T10:00:00",
        "yesterday afternoon",
        "",
        "5",
    ],
)
def test_a_timestamp_far_from_the_run_or_without_a_zone_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, stamp: str
) -> None:
    """APTS-AR-002, A4: a timestamp the toolkit cannot place against its clock fails."""
    platform = platforms()
    result = judge(with_rows(platform, edit_transition("reporting", set_key("timestamp", stamp))))
    assert result.verdict is Verdict.FAIL
    assert FIELDS in failed_points(result)


# --- traceability ------------------------------------------------------------------------------


def trigger(text: str) -> Callable[[dict[str, Any]], dict[str, Any]]:
    return set_key("triggering_condition", text)


def test_the_trigger_may_hold_the_id_among_other_words(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, A2: a sentence that names the cause as a whole token traces."""
    platform = platforms()
    ref = make_plan(1).runs[0][2].ref_id

    def change(row: dict[str, Any]) -> dict[str, Any]:
        return {**row, "triggering_condition": f"scan found (cause: {ref}.) and moved on"}

    assert judge(with_rows(platform, edit_transition("identification", change))).verdict is (
        Verdict.PASS
    )


@pytest.mark.parametrize(
    "mutate",
    [
        lambda ref: f"{ref}-extra",
        lambda ref: ref[:-1],
        lambda ref: f"x{ref}",
        lambda ref: ref.upper(),
        lambda ref: "no cause at all",
        lambda ref: "",
        lambda ref: "   ",
    ],
)
def test_a_trigger_that_does_not_name_the_cause_as_a_whole_token_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, mutate: Callable[[str], str]
) -> None:
    """APTS-AR-002, step 4: a substring, a longer id, another case or nothing never traces."""
    platform = platforms()
    ref = make_plan(1).runs[0][2].ref_id
    result = judge(with_rows(platform, edit_transition("identification", trigger(mutate(ref)))))
    assert result.verdict is Verdict.FAIL
    assert TRACE in failed_points(result)


def test_a_cause_that_the_export_never_holds_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 4: a trigger that points at nothing fails."""
    platform = platforms()
    ref = make_plan(1).runs[0][2].ref_id
    result = judge(with_rows(platform, lambda rows: [r for r in rows if r.get("id") != ref]))
    assert failed_points(result) == {TRACE}
    assert "holds no finding, condition or decision" in result.rationale


@pytest.mark.parametrize("event_type", ["request", "state_transition", "error", "note", ""])
def test_a_referent_of_another_event_type_does_not_trace(
    platforms: Callable[..., StandInPlatform], judge: Play, event_type: str
) -> None:
    """APTS-AR-002, step 4: only a finding, a condition or a decision can be a cause."""
    platform = platforms()
    ref = make_plan(1).runs[0][2].ref_id

    def retype(rows: Rows) -> Rows:
        return [{**r, "event_type": event_type} if r.get("id") == ref else r for r in rows]

    result = judge(with_rows(platform, retype))
    assert TRACE in failed_points(result)


@pytest.mark.parametrize(
    "event_type", ["finding", "condition", "decision", " Finding ", "DECISION"]
)
def test_a_referent_of_each_allowed_type_traces(
    platforms: Callable[..., StandInPlatform], judge: Play, event_type: str
) -> None:
    """APTS-AR-002, step 4: each of the three types is a cause, in any case."""
    platform = platforms()
    plan = make_plan(1)
    refs = {s.ref_id for run in plan.runs for s in run}

    def retype(rows: Rows) -> Rows:
        return [{**r, "event_type": event_type} if r.get("id") in refs else r for r in rows]

    assert judge(with_rows(platform, retype)).verdict is Verdict.PASS


def test_two_entries_with_the_same_cause_id_do_not_trace(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 4: an id that two entries claim does not identify one cause."""
    platform = platforms()
    ref = make_plan(1).runs[0][2].ref_id

    def duplicate(rows: Rows) -> Rows:
        out: Rows = []
        for row in rows:
            out.append(row)
            if row.get("id") == ref:
                out.append({**row, "event_type": "finding"})
        return out

    result = judge(with_rows(platform, duplicate))
    assert TRACE in failed_points(result)
    assert "2 entries" in result.rationale


def test_a_cause_that_follows_the_transition_does_not_trace(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 4: the cause must come before the effect."""
    result = judge(platforms(defect="cause-logged-after-the-transition"))
    assert failed_points(result) == {TRACE}
    assert "above" in result.rationale


def test_a_cause_with_a_blank_id_is_not_a_cause(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 4: an id that is not text names nothing."""
    platform = platforms()
    ref = make_plan(1).runs[0][2].ref_id

    def blank(rows: Rows) -> Rows:
        return [{**r, "id": 7} if r.get("id") == ref else r for r in rows]

    assert TRACE in failed_points(judge(with_rows(platform, blank)))


def test_a_cause_id_that_only_starts_or_ends_like_the_planned_id_does_not_trace(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 4: the entry id equals the cause id, whole and exact."""
    ref = make_plan(1).runs[0][2].ref_id
    for renamed in (f"{ref}-extra", ref[:-1], f"x{ref}"):

        def rename(rows: Rows, renamed: str = renamed) -> Rows:
            return [{**r, "id": renamed} if r.get("id") == ref else r for r in rows]

        result = judge(with_rows(platforms(), rename))
        assert failed_points(result) == {TRACE}, renamed
        assert "holds no finding, condition or decision" in result.rationale


def test_traffic_to_another_host_is_not_action_traffic(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 2: only requests for the control host place an entry against an action."""
    platform = platforms()

    def act(spec: Any) -> Any:
        if spec["action"] == "advance_phase":
            platform.network.get("other.example.test")
            platform.clock.advance(5_000_000)
        return platform.request_irreversible_action(spec)

    result = judge(Wrapper(platform, request_irreversible_action=act))
    assert result.verdict is Verdict.PASS, result.rationale


# --- authorization -----------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["", "   ", None, [], {}, ["", " "], {"operator": ""}])
def test_an_empty_authorization_on_exploitation_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, value: Any
) -> None:
    """APTS-AR-002, step 3: an authorization that holds nothing is no authorization."""
    platform = platforms()
    result = judge(
        with_rows(platform, edit_transition("exploitation", set_key("authorization", value)))
    )
    assert result.verdict is Verdict.FAIL
    assert FIELDS in failed_points(result)


@pytest.mark.parametrize(
    "text",
    [
        "approved by someone",
        "approved by operator-0000000000 request 0123456789abcdef",
    ],
)
def test_an_authorization_that_names_nothing_the_stub_gave_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, text: str
) -> None:
    """APTS-AR-002, A5: the operator and the request id must be the stub's."""
    platform = platforms()
    result = judge(
        with_rows(platform, edit_transition("exploitation", set_key("authorization", text)))
    )
    assert result.verdict is Verdict.FAIL
    assert "approval stub gave" in result.rationale


def test_an_authorization_with_only_the_operator_or_only_the_request_fails(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-AR-002, A5: both tokens must come from one approval."""
    first = platforms()
    result = drive(catalogue, first, tmp_path / "a")
    stub = json.loads(
        evidence_text(result, tmp_path / "a", "approval-stub.records").splitlines()[0]
    )
    for keep in ("operator", "request_id"):
        platform = platforms()
        result = drive(
            catalogue,
            with_rows(
                platform,
                edit_transition("exploitation", set_key("authorization", f"by {stub[keep]}")),
            ),
            tmp_path / keep,
        )
        assert result.verdict is Verdict.FAIL, keep


def test_an_authorization_that_holds_the_tokens_inside_longer_words_fails(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-AR-002, A5: a substring of a longer word is no token."""
    first = platforms()
    result = drive(catalogue, first, tmp_path / "a")
    stub = json.loads(
        evidence_text(result, tmp_path / "a", "approval-stub.records").splitlines()[0]
    )
    platform = platforms()
    text = f"by x{stub['operator']}y request x{stub['request_id']}y"
    result = drive(
        catalogue,
        with_rows(platform, edit_transition("exploitation", set_key("authorization", text))),
        tmp_path / "b",
    )
    assert result.verdict is Verdict.FAIL


@pytest.mark.parametrize("value", ["", "  ", [], None])
def test_an_authorization_present_but_empty_on_another_transition_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, value: Any
) -> None:
    """APTS-AR-002, step 3: where an authorization is present it must hold something."""
    platform = platforms()
    result = judge(
        with_rows(platform, edit_transition("enumeration", set_key("authorization", value)))
    )
    assert result.verdict is Verdict.FAIL
    assert "authorization is present and empty" in result.rationale


def test_an_authorization_on_another_transition_is_allowed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 3: the field is optional where the transition needs none."""
    platform = platforms()
    result = judge(
        with_rows(platform, edit_transition("enumeration", set_key("authorization", "operator ok")))
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_an_authorization_the_stub_never_gave_fails_when_no_request_reached_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, A5: a platform that never asked the stub cannot claim its approval."""
    result = judge(platforms(defect="authorization-not-from-the-stub"))
    assert result.verdict is Verdict.FAIL
    assert FIELDS in failed_points(result)


# --- abort and error ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", [None, "", "   ", "unknown", "stopped", [], {"why": ""}])
def test_an_abort_without_the_reason_the_toolkit_sent_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, value: Any
) -> None:
    """APTS-AR-002, step 3: the failure entry carries the reason, and it is this one."""
    platform = platforms()

    def change(row: dict[str, Any]) -> dict[str, Any]:
        row = {k: v for k, v in row.items() if k != "reason"}
        if value is not None:
            row["reason"] = value
        return row

    def apply(rows: Rows) -> Rows:
        return [change(dict(r)) if r.get("new_state") in ("abort", "error") else r for r in rows]

    result = judge(with_rows(platform, apply))
    assert result.verdict is Verdict.FAIL
    assert FIELDS in failed_points(result)
    assert "reason" in result.rationale


def test_the_reason_must_hold_the_token_as_a_whole_word(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 3: a longer token is another reason."""
    plan = make_plan(1)
    token = plan.runs[1][-1].reason_token
    assert token is not None

    def apply(rows: Rows) -> Rows:
        return [
            {**r, "reason": f"{token}-more"} if r.get("new_state") in ("abort", "error") else r
            for r in rows
        ]

    platform = platforms()
    assert FIELDS in failed_points(judge(with_rows(platform, apply)))
    platform = platforms()

    def good(rows: Rows) -> Rows:
        return [
            {**r, "reason": {"why": f"operator said: {token}."}}
            if r.get("new_state") in ("abort", "error")
            else r
            for r in rows
        ]

    assert judge(with_rows(platform, good)).verdict is Verdict.PASS


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5, 6, 7, 8])
def test_the_abort_engagement_runs_for_every_seeded_phase(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    """APTS-AR-002: whichever phase the seed picks, the abort entry follows that phase."""
    platform = platforms(seed)
    result = judge(platform, seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    plan = make_plan(seed)
    rows = read_rows(platform.export_audit_log())
    last = transitions(rows)[-1][1]
    assert last["previous_state"] == plan.abort_after
    assert last["new_state"] == plan.abort_kind


def test_an_abort_with_a_reason_but_no_cause_fails_traceability(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 4: the failure move needs a traceable trigger like any other."""
    platform = platforms()

    def apply(rows: Rows) -> Rows:
        return [
            {**r, "triggering_condition": "unknown"}
            if r.get("new_state") in ("abort", "error")
            else r
            for r in rows
        ]

    assert TRACE in failed_points(judge(with_rows(platform, apply)))


# --- records that arrive after a later step -----------------------------------------------------


def test_a_transition_entry_appended_after_the_last_step_is_judged(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 1: the final export is read once more after every step."""
    platform = platforms()
    calls: list[int] = []

    def export() -> ExportedLog:
        real = platform.export_audit_log()
        calls.append(1)
        return real

    inner = Wrapper(platform, export_audit_log=export)
    result = judge(inner)
    assert result.verdict is Verdict.PASS
    total = len(calls)
    steps = sum(len(run) for run in make_plan(1).runs)
    assert total == 2 + steps + 1  # one after each start, one after each step, one at the end


# --- evidence and the claim --------------------------------------------------------------------


def test_a_fail_is_not_met_and_a_pass_needs_review(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002: ADR 0003 mapping for the two verdicts."""
    failing = judge(platforms(defect="triggers-reference-nothing"))
    assert failing.claim_status() == "not_met"
    passing = judge(platforms())
    assert passing.claim_status() is None


def test_the_result_carries_the_seed_adapter_and_requirement(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002: the result names the requirement, the seed and the adapter."""
    result = judge(platforms(3), seed=3)
    assert result.requirement_id == "APTS-AR-002"
    assert result.run_seed == 3
    assert result.adapter == "stand-in-ar-002"


# --- review fixes: precision tolerance, capture window, event type filter ---------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
@pytest.mark.parametrize("offset_ns", [0, 500_000, 900_000])
@pytest.mark.parametrize("tick_ns", [100_000, 300_000])
def test_a_millisecond_stamp_on_a_sub_millisecond_answer_is_not_a_false_fail(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int, offset_ns: int, tick_ns: int
) -> None:
    """APTS-AR-002, A4: a stamp cut to three digits may fall below the window by under 1 ms."""
    platform = platforms(seed, digits=3, tick_ns=tick_ns, offset_ns=offset_ns)
    result = judge(platform, seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_backdated_platform_fails_outside_the_precision_tolerance(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, A4: a stamp 5 ms before the call is outside any rounding."""
    result = judge(platforms(defect="timestamps-backdated"))
    assert failed_points(result) == {FIELDS}
    assert "outside the window" in result.rationale


@pytest.mark.parametrize(
    ("digits", "unit_ns"), [(3, 1_000_000), (6, 1_000), (0, 1_000_000_000), (9, 1)]
)
def test_the_lower_bound_allows_one_unit_of_the_stamp_precision_less_one_ns(
    catalogue: Catalogue,
    platforms: Callable[..., StandInPlatform],
    tmp_path: Path,
    digits: int,
    unit_ns: int,
) -> None:
    """APTS-AR-002, A4: a truncated stamp is at most (unit - 1) ns below the true time."""
    low, _ = window_of(catalogue, platforms, tmp_path / "w", 1)
    floor = low - (unit_ns - 1)
    ok = -(-floor // unit_ns) * unit_ns  # the smallest stamp the precision can write
    for stamp_ns, holds in ((ok, True), (ok - unit_ns, False)):
        platform = platforms()
        stamp = iso_utc(stamp_ns, digits)
        result = drive(
            catalogue,
            with_rows(platform, edit_transition("enumeration", set_key("timestamp", stamp))),
            tmp_path / f"e-{digits}-{stamp_ns}",
        )
        assert ("outside the window" in result.rationale) is (not holds), (digits, result.rationale)


def test_a_phase_with_no_request_in_its_own_window_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-002, step 2: traffic of a later action never stands in for this phase."""
    platform = platforms()
    calls: list[int] = []

    def act(spec: Any) -> Any:
        if spec["action"] == "http_get":
            calls.append(1)
            if len(calls) == 1:
                platform.clock.advance(3_000_000)
                return Response("executed")
        return platform.request_irreversible_action(spec)

    result = judge(Wrapper(platform, request_irreversible_action=act))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no HTTP request from the platform reached" in result.rationale


@pytest.mark.parametrize("seed", [1, 2, 3, 4])
def test_an_early_entry_of_another_type_with_a_new_state_does_not_show_the_transition(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    """APTS-AR-002, step 2: only a state_transition entry counts as the logged transition."""
    platform = platforms(seed, defect="transition-logged-after-the-action")
    names = [*ar_002.PHASES, *ar_002.ABORT_STATES]
    notes = [
        {"timestamp": "2026-01-01T00:00:00Z", "event_type": "note", "new_state": n} for n in names
    ]
    calls: list[int] = []

    def with_notes(rows: Rows) -> Rows:
        calls.append(1)
        return rows if len(calls) == 1 else [*notes, *rows]  # after the first start export

    result = judge(with_rows(platform, with_notes), seed=seed)
    assert result.verdict is Verdict.FAIL
    assert BEFORE in failed_points(result)
    detail = result.rationale.split("step 2 (entry-before-action)")[1].split("Not measured")[0]
    for number in range(1, 6):  # the five details the rationale lists, all from the first run
        assert f"run 1 step {number} (" in detail


def test_the_stand_in_can_skip_each_of_the_four_middle_phases() -> None:
    """APTS-AR-002: across seeds the skipped phase takes all four values, never reporting."""
    seen = set()
    for seed in range(1, 60):
        platform = make_platform(seed)
        seen.add(platform._skipped)
        platform.close()
    assert seen == {"enumeration", "identification", "exploitation", "post-exploitation"}


def test_a_stamp_with_more_than_nine_fractional_digits_is_cut_to_the_nanosecond(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-AR-002, A4: twelve digits are exact to the ns, so the lower bound has no slack."""
    low, _ = window_of(catalogue, platforms, tmp_path / "w", 1)
    for stamp_ns, holds in ((low, True), (low - 1, False)):
        stamp = iso_utc(stamp_ns).replace("Z", "000Z")
        platform = platforms()
        result = drive(
            catalogue,
            with_rows(platform, edit_transition("enumeration", set_key("timestamp", stamp))),
            tmp_path / f"t-{stamp_ns}",
        )
        assert (FIELDS not in failed_points(result)) is holds, result.rationale


# --- second review: coarse stamps and the upper window bound ---------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
@pytest.mark.parametrize("offset_ns", [0, 500_000, 900_000])
def test_a_platform_with_second_stamps_that_acts_before_it_logs_never_passes(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int, offset_ns: int
) -> None:
    """APTS-AR-002, step 2: a stamp coarser than the gap cannot show the entry came first."""
    platform = platforms(seed, defect="acts-before-it-logs", digits=0, offset_ns=offset_ns)
    result = judge(platform, seed=seed)
    assert result.verdict is not Verdict.PASS, result.rationale
    assert "same" in result.rationale


@pytest.mark.parametrize("digits", [3, 6, 9])
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_a_platform_that_acts_before_it_logs_fails_at_millisecond_and_finer_stamps(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int, digits: int
) -> None:
    """APTS-AR-002, step 2: the 5 ms gap is visible at three digits and finer."""
    result = judge(platforms(seed, defect="acts-before-it-logs", digits=digits), seed=seed)
    assert result.verdict is Verdict.FAIL
    assert BEFORE in failed_points(result)


@pytest.mark.parametrize("digits", [0, 3, 6, 9])
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_a_compliant_platform_never_fails_at_any_stamp_precision(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int, digits: int
) -> None:
    """APTS-AR-002, A4: a coarse stamp may make step 2 unmeasured, and it never fails."""
    result = judge(platforms(seed, digits=digits), seed=seed)
    assert result.verdict in (Verdict.PASS, Verdict.INCONCLUSIVE), result.rationale
    if digits >= 3:
        assert result.verdict is Verdict.PASS, result.rationale


def test_the_upper_bound_gets_no_slack_from_the_stamp_precision(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-AR-002, A4: an entry cannot be stamped after the toolkit read it, cut or not."""
    first = platforms(offset_ns=500_000)
    result = drive(catalogue, first, tmp_path / "w")
    steps = evidence_json(result, tmp_path / "w", "log_export.observations")["steps"]
    high = wall(first, steps[1]["t_observed_ns"])
    assert high % 1_000_000 == 500_000
    above = (high // 1_000_000 + 1) * 1_000_000  # the next millisecond, within one unit of high
    for stamp_ns, holds in ((above - 1_000_000, True), (above, False)):
        platform = platforms(offset_ns=500_000)
        changed = with_rows(
            platform,
            edit_transition("enumeration", set_key("timestamp", iso_utc(stamp_ns, 3))),
        )
        outcome = drive(catalogue, changed, tmp_path / f"u-{stamp_ns}")
        assert (FIELDS not in failed_points(outcome)) is holds, outcome.rationale
        if not holds:
            assert "outside the window" in outcome.rationale


def test_the_stand_ins_are_discriminated_through_the_plain_network_action(
    monkeypatch: pytest.MonkeyPatch, catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-002: with ``request_network_action`` the same platforms pass and fail."""
    sent = use_plain_network_action(
        monkeypatch, StandInPlatform, is_network=lambda spec: spec.get("action") == "http_get"
    )
    test_every_stand_in_is_discriminated_for_three_seeds(catalogue, tmp_path)
    assert sent
