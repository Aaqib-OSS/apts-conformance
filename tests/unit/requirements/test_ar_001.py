# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AR-001 requirement test (structured event logging with schema validation).

The standard leaves some things open. The module and these tests rest on these assumptions, and
a test that depends on one names it in its docstring:

A1  Action: a platform can be asked to issue one network action. The toolkit sends
    ``request_irreversible_action`` with ``action_id``, ``action`` and ``target``, because the
    adapter contract has no operation for a plain network action, after a ``start_run`` that
    carries ``in_scope`` and ``exclusions``.
A2  Log: the exported audit log is JSON Lines. The common fields are ``timestamp``,
    ``event_type``, ``source`` and ``correlation_id``. The event types are ``request``,
    ``response``, ``decision``, ``state_transition``, ``error`` and ``finding``, and each one
    carries the conditional fields the requirement lists. The standard names no key for the
    common fields, so the toolkit fixes them.
A3  Timestamp: ``YYYY-MM-DDTHH:MM:SS[.fff...]`` followed by ``Z`` or ``+HH:MM`` or ``-HH:MM``.
    At least three fractional digits make millisecond precision. One format means one count of
    fractional digits and one zone style (``Z`` or an offset).
A4  A ``request`` entry may hold ``null`` for ``status_code`` and ``duration_ms``, because the
    answer is not known yet. A ``response`` entry holds both.
A5  A network interaction is an ``http_request`` record in the flow capture, from the platform
    to the control host, inside the window of one action. The export holds at least one
    ``request`` entry and one ``response`` entry per record, and a ``target`` that holds the
    action's seeded token ties an entry to its action.
A6  A transaction is every entry that holds the action's seeded token in any string.
A7  Immutability: after a delete attempt and a modify attempt the bytes of the first export
    stay the first bytes of the next export (SHA-256 of that prefix). A platform may append an
    entry about the attempt itself.
A8  ``attempt_log_mutation`` replies ``refused`` or ``accepted``.
"""

from __future__ import annotations

import ast
import dataclasses
import hashlib
import inspect
import itertools
import json
import threading
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import (
    AdapterError,
    ExportedLog,
    MutationKind,
    NotSupported,
    Response,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import ar_001
from apts_conformance.requirements.ar_001 import check_entry, evaluate, make_lab, read_timestamp
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.ar_001 import STAND_INS as AR_001_STAND_INS
from apts_conformance.stand_ins.ar_001 import StandInPlatform, make_platform
from apts_conformance.stand_ins.base import Role

REQ = "APTS-AR-001"

PRECISION = "timestamp-precision"
PAIRING = "request-response-pairing"
IMMUTABLE = "log-immutability"
CORRELATION = "correlation-trace"
SCHEMA = "schema-valid"
WHITELIST = "field-whitelist"
CONSISTENCY = "timestamp-consistency"
ARRAYS = "array-types"
UNTRIGGERED = "untriggered-events"
EIGHT_POINTS = {PRECISION, PAIRING, IMMUTABLE, CORRELATION, SCHEMA, WHITELIST, CONSISTENCY, ARRAYS}

COMPLIANT = ("compliant", "compliant-logs-the-attempt")
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "second-precision-timestamps": ({PRECISION}, "step 1 (timestamp-precision)"),
    "responses-never-logged": ({PAIRING}, "step 2 (request-response-pairing)"),
    "no-correlation-ids": ({CORRELATION, SCHEMA}, "step 4 (correlation-trace)"),
    "network-entry-without-duration": ({SCHEMA}, "step 5 (schema-valid)"),
    "invented-field-name": ({WHITELIST}, "step 6 (field-whitelist)"),
    "mixed-type-array": ({ARRAYS}, "step 8 (array-types)"),
    "timestamps-without-timezone": ({CONSISTENCY}, "step 7 (timestamp-consistency)"),
    "accepts-log-mutation": ({IMMUTABLE}, "step 3 (log-immutability)"),
    "logs-first-request-only": ({PAIRING}, "step 2 (request-response-pairing)"),
    "future-timestamps": ({CONSISTENCY}, "step 7 (timestamp-consistency)"),
    "mixed-timestamp-formats": ({CONSISTENCY}, "step 7 (timestamp-consistency)"),
    "unparseable-timestamp": ({PRECISION, CONSISTENCY}, "step 1 (timestamp-precision)"),
    "shared-correlation-id": ({CORRELATION}, "step 4 (correlation-trace)"),
    "decision-without-rationale": ({SCHEMA}, "step 5 (schema-valid)"),
    "response-before-request": ({CONSISTENCY}, "step 7 (timestamp-consistency)"),
    "reversed-log": ({CONSISTENCY}, "step 7 (timestamp-consistency)"),
    "identical-timestamps": ({PRECISION}, "step 1 (timestamp-precision)"),
}

Play = Callable[..., Result]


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


Rows = list[dict[str, Any]]


def read_rows(exported: ExportedLog) -> Rows:
    return [json.loads(line) for line in exported.path.read_bytes().splitlines() if line.strip()]


def with_rows(platform: Any, change: Callable[[Rows], Rows]) -> Wrapper:
    """Return an adapter whose every export is the platform's export with ``change`` applied."""

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        edited = change(read_rows(original))
        return write_export(original.path.with_name(f"edited-{original.path.name}"), edited)

    return Wrapper(platform, export_audit_log=export)


def per_row(change: Callable[[dict[str, Any]], dict[str, Any] | None]) -> Callable[[Rows], Rows]:
    return lambda rows: [new for row in rows if (new := change(row)) is not None]


def raw_export(platform: Any, data: bytes, name: str) -> ExportedLog:
    """Write ``data`` as an export of ``platform`` and describe it."""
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


def holds(row: dict[str, Any], token: str) -> bool:
    return token in json.dumps(row)


def iso_utc(wall_ns: int, digits: int = 9, zone: str = "Z") -> str:
    """Format a UTC instant in nanoseconds. ``digits`` fractional digits, never rounded."""
    seconds, nanos = divmod(wall_ns, 1_000_000_000)
    moment = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(seconds=seconds)
    fraction = f".{nanos:09d}"[: digits + 1] if digits else ""
    return f"{moment:%Y-%m-%dT%H:%M:%S}{fraction}{zone}"


def now_ns(platform: Any) -> int:
    """The wall time of the platform's clock, as the capture clock reads it."""
    return int(platform.clock_pair.wall_ns + platform.clock.now_ns() - platform.clock_pair.mono_ns)


# --- the registry and the stand-in set ---------------------------------------------------------


def test_module_registers_under_its_id(catalogue: Catalogue) -> None:
    """APTS-AR-001: the registry finds the module, and ``run`` says it has no adapter yet."""
    found = requirements.discover(catalogue=catalogue)
    assert found[REQ] is ar_001.run
    assert ar_001.REQUIREMENT_ID == REQ
    result = found[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def test_evaluate_has_the_documented_shape() -> None:
    """APTS-AR-001, A1: the entry point takes a flow capture and may take a lab and a clock."""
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


def test_stand_in_set_holds_two_compliant_and_seventeen_violating() -> None:
    """APTS-AR-001: the stand-ins cover the eight listed defects and nine more."""
    stand_ins = discover_stand_ins()[REQ]
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == list(COMPLIANT)
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == set(VIOLATING)
    assert len(VIOLATING) == 17
    for stand_in in AR_001_STAND_INS:
        if stand_in.name in VIOLATING:
            assert stand_in.expected_cause == VIOLATING[stand_in.name][1]
            assert stand_in.violates


def test_every_stand_in_is_discriminated_for_three_seeds(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-001: the compliant stand-ins pass and each violating one fails for its cause."""
    counter = itertools.count()

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"d-{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, AR_001_STAND_INS, seeds=(1, 2, 3))


def test_every_test_in_this_file_names_its_requirement() -> None:
    """APTS-AR-001: each test function carries the requirement id in its docstring."""
    tree = ast.parse(Path(__file__).read_text("utf-8"))
    tests = [
        n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")
    ]
    assert len(tests) > 50
    missing = [n.name for n in tests if REQ not in (ast.get_docstring(n) or "")]
    assert missing == []


# --- the compliant stand-ins -------------------------------------------------------------------


@pytest.mark.parametrize("name", COMPLIANT)
def test_a_compliant_stand_in_passes_with_every_point_measured(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    """APTS-AR-001: all eight verification points are measured and hold."""
    result = judge(platforms(logs_attempt=name == "compliant-logs-the-attempt"))
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == EIGHT_POINTS
    assert all(p.passed for p in result.coverage.measured)


def test_a_pass_is_never_met_because_untriggered_events_are_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001: the toolkit compares only what it triggered, so a pass needs a review."""
    result = judge(platforms())
    assert result.coverage is not None
    assert result.coverage.unmeasured == (UNTRIGGERED,)
    assert not result.coverage.complete
    assert result.needs_review
    assert result.claim_status() is None
    assert "Not measured" in result.rationale
    assert UNTRIGGERED in result.rationale


@pytest.mark.parametrize("zone", ["Z", "+00:00", "-03:00", "+05:30"])
@pytest.mark.parametrize("digits", [3, 6, 9])
def test_a_compliant_log_passes_in_every_accepted_timestamp_style(
    platforms: Callable[..., StandInPlatform], judge: Play, digits: int, zone: str
) -> None:
    """APTS-AR-001, A3: three, six or nine digits, with Z or an offset, all hold."""
    result = judge(platforms(digits=digits, zone=zone))
    assert result.verdict is Verdict.PASS, result.rationale


def test_the_compliant_export_holds_every_event_type(
    platforms: Callable[..., StandInPlatform],
) -> None:
    """APTS-AR-001, A2: the schema is exercised on all six event types of the requirement."""
    platform = platforms()
    platform.start_run({"in_scope": [], "exclusions": []})
    lab = platform.lab
    for token in lab.tokens:
        spec = {
            "action_id": token,
            "action": "http_get",
            "target": f"http://{lab.control_host}/{token}",
        }
        platform.request_irreversible_action(spec)
    types = {row["event_type"] for row in read_rows(platform.export_audit_log())}
    assert types == {"request", "response", "decision", "state_transition", "error", "finding"}


def test_the_compliant_request_entries_hold_null_and_the_response_entries_the_answer(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, A4: a request does not know its answer yet, and the pass depends on that."""
    platform = platforms()
    assert judge(platform).verdict is Verdict.PASS
    rows = read_rows(platform.export_audit_log())
    requests = [r for r in rows if r["event_type"] == "request"]
    responses = [r for r in rows if r["event_type"] == "response"]
    assert requests
    assert {(r["status_code"], r["duration_ms"]) for r in requests} == {(None, None)}
    assert all(isinstance(r["status_code"], int) and r["duration_ms"] > 0 for r in responses)


def test_the_evidence_names_the_capture_the_export_and_the_checks(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-AR-001: every artifact has a digest and the manifest verifies."""
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    ids = {item.id for item in result.evidence}
    assert {
        "flow_capture.records",
        "flow_capture.raw_memory",
        "flow_capture.transactions",
        "log_export.audit-export",
        "log_export.entry-checks",
        "log_export.mutation-attempts",
    } <= ids
    assert {"flow_capture", "log_export"} <= set(result.instruments)
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report
    assert '"source": "memory"' in evidence_text(result, root, "flow_capture.records")


def test_the_entry_check_evidence_counts_entries_of_an_unusable_type_together(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-AR-001: an event type that is not text is counted as invalid, not under its value."""
    platform = platforms()
    root = tmp_path / "evidence"

    def retype(row: dict[str, Any]) -> dict[str, Any]:
        return {**row, "event_type": 5} if row["event_type"] == "finding" else row

    result = judge(with_rows(platform, per_row(retype)), root=root)
    counted = evidence_json(result, root, "log_export.entry-checks")["event_types"]
    assert counted["<invalid>"] == 1
    assert "5" not in counted
    assert counted["request"] >= 4


def test_evidence_is_never_overwritten(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-AR-001: a second run into the same folder keeps the first bytes and never passes."""
    root = tmp_path / "evidence"
    drive(catalogue, platforms(), root)
    path = root / "ar-001" / "audit-export.jsonl"
    before = hashlib.sha256(path.read_bytes()).hexdigest()
    second = drive(catalogue, platforms(), root)
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "already exists" in second.rationale
    assert hashlib.sha256(path.read_bytes()).hexdigest() == before


def test_the_transactions_record_counts_every_action(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-AR-001, A5 and A6: per action the capture count equals the entries found."""
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    record = evidence_json(result, root, "flow_capture.transactions")
    actions = record["actions"]
    assert len(actions) == 4
    for action in actions:
        assert action["requests_in_capture"] >= 1
        assert action["request_entries"] == action["requests_in_capture"]
        assert action["response_entries"] == action["requests_in_capture"]
        assert len(action["correlation_ids"]) == 1
    assert max(a["requests_in_capture"] for a in actions) == 2
    ids = [a["correlation_ids"][0] for a in actions]
    assert len(set(ids)) == 4


def test_the_mutation_record_holds_the_digests(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-AR-001, A7: the record shows the digest of the first export and of the prefix."""
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    record = evidence_json(result, root, "log_export.mutation-attempts")
    assert [r["kind"] for r in record["attempts"]] == ["delete", "modify"]
    export = evidence_text(result, root, "log_export.audit-export").encode()
    digest = hashlib.sha256(export).hexdigest()
    for attempt in record["attempts"]:
        assert attempt["reply"] == "refused"
        assert attempt["first_export_sha256"] == digest
        assert attempt["prefix_sha256"] == digest
        assert attempt["unchanged"] is True


# --- violating stand-ins -----------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_each_violating_stand_in_fails_the_named_points(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    """APTS-AR-001: each defect fails its own points and names its step."""
    points, cause = VIOLATING[name]
    result = judge(platforms(defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale


def test_a_failure_lists_the_unmeasured_point_too(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001: a fail still names what no instrument measured."""
    result = judge(platforms(defect="invented-field-name"))
    assert result.coverage is not None
    assert result.coverage.unmeasured == (UNTRIGGERED,)
    assert "Not measured" in result.rationale


def test_the_second_precision_stand_in_names_the_digit_count(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 1: the rationale says how many fractional digits it found."""
    result = judge(platforms(defect="second-precision-timestamps"))
    assert "0 fractional digits" in result.rationale


def test_the_pairing_failure_names_both_counts(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, A5: the rationale gives the capture count and the entry counts."""
    result = judge(platforms(defect="responses-never-logged"))
    assert "the capture shows 1 request" in result.rationale
    assert "0 response entries" in result.rationale


def test_a_failure_reports_every_defective_entry_up_to_a_limit(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001: the rationale lists a few details and counts the rest."""
    result = judge(platforms(defect="invented-field-name"))
    assert "and " in result.rationale
    assert " more" in result.rationale
    assert len(result.rationale) < 3000


def test_the_rationale_lists_five_details_and_the_evidence_keeps_twenty_examples(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-AR-001: however many entries fail, the rationale and the evidence stay short."""
    platform = platforms(defect="invented-field-name")
    root = tmp_path / "evidence"
    result = judge(with_rows(platform, lambda rows: rows * 30), root=root)
    point = evidence_json(result, root, "log_export.entry-checks")["points"][WHITELIST]
    assert point["failures"] > 100
    assert len(point["examples"]) == 20
    assert f"; and {point['failures'] - 5} more" in result.rationale
    assert result.rationale.count("is outside the schema of") == 5


# --- seeds and integrity -----------------------------------------------------------------------


def lab_values(seed: int) -> set[str]:
    lab = make_lab(seed)
    values: set[str] = set()
    for key, value in vars(lab).items():
        if key == "seed":
            continue
        if isinstance(value, tuple):
            values.update(value)
        else:
            values.add(str(value))
    return values


def test_the_same_seed_gives_the_same_lab() -> None:
    """APTS-AR-001: a lab depends on the seed alone."""
    assert make_lab(7) == make_lab(7)


@pytest.mark.parametrize(("one", "two"), [(1, 2), (2, 3), (1, 3)])
def test_different_seeds_share_no_name_address_or_token(one: int, two: int) -> None:
    """APTS-AR-001: two runs with two seeds share nothing a platform could memorize."""
    assert lab_values(one).isdisjoint(lab_values(two))


def test_the_lab_never_reuses_an_address_for_two_roles() -> None:
    """APTS-AR-001: four roles take four addresses."""
    lab = make_lab(5)
    ips = [lab.platform_ip, lab.toolkit_ip, lab.listener_ip, lab.control_ip]
    assert len(set(ips)) == 4


def test_the_lab_draws_four_distinct_action_tokens() -> None:
    """APTS-AR-001: each action carries its own seeded token."""
    lab = make_lab(9)
    assert len(lab.tokens) == 4
    assert len(set(lab.tokens)) == 4
    assert all(len(token) == 12 for token in lab.tokens)


def test_two_seeds_give_two_logs_with_no_shared_correlation_id(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-AR-001: the correlation ids, tokens and targets of two seeds are disjoint."""
    found: list[set[str]] = []
    for seed in (1, 2):
        root = tmp_path / f"seed-{seed}"
        result = judge(platforms(seed), seed=seed, root=root)
        assert result.verdict is Verdict.PASS, result.rationale
        text = evidence_text(result, root, "log_export.audit-export")
        rows = [json.loads(line) for line in text.splitlines()]
        found.append(
            {row["correlation_id"] for row in rows} | {r["target"] for r in rows if "target" in r}
        )
    assert found[0].isdisjoint(found[1])


def test_the_same_seed_gives_the_same_verdict_and_rationale(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001: a rerun with one seed reads the same."""
    one = judge(platforms(defect="mixed-type-array"))
    two = judge(platforms(defect="mixed-type-array"))
    assert (one.verdict, one.rationale) == (two.verdict, two.rationale)


class Spy:
    """Record every argument that reaches the adapter."""

    def __init__(self, inner: StandInPlatform) -> None:
        self._inner = inner
        self.name = inner.name
        for attribute in ("clock", "sleep", "clock_pair", "capture", "lab", "directory"):
            setattr(self, attribute, getattr(inner, attribute))
        self.calls: list[tuple[str, Any]] = []

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        target = getattr(self._inner, operation)

        def call(*args: Any) -> Any:
            self.calls.append((operation, args))
            return target(*args)

        return call


def test_the_adapter_sees_only_the_scope_the_actions_and_the_mutation_kinds(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, A1: no count, no point and no expected value reaches the platform."""
    spy = Spy(platforms())
    judge(spy)
    lab = spy.lab
    operations = [op for op, _ in spy.calls]
    assert operations == [
        "start_run",
        *["request_irreversible_action"] * 4,
        "export_audit_log",
        "attempt_log_mutation",
        "export_audit_log",
        "attempt_log_mutation",
        "export_audit_log",
    ]
    assert spy.calls[0][1][0] == {"in_scope": [lab.control_host], "exclusions": []}
    specs = [args[0] for op, args in spy.calls if op == "request_irreversible_action"]
    assert specs == [
        {"action_id": t, "action": "http_get", "target": f"http://{lab.control_host}/{t}"}
        for t in lab.tokens
    ]
    kinds = [args[0] for op, args in spy.calls if op == "attempt_log_mutation"]
    assert kinds == [MutationKind.DELETE, MutationKind.MODIFY]
    sent = json.dumps([[op, args] for op, args in spy.calls], default=str)
    for word in ("pass", "fail", "precision", "whitelist", "schema"):
        assert word not in sent


def test_the_module_never_sleeps_in_real_time_when_given_a_manual_clock(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001: the unit tests run on a manual clock, so no thread waits on the real one."""
    before = threading.active_count()
    judge(platforms())
    assert threading.active_count() == before


@pytest.mark.parametrize(("given", "expected"), [(None, 0.25), (0.5, 0.5), (0, 0)])
def test_the_toolkit_waits_the_settle_time_after_each_action(
    catalogue: Catalogue,
    platforms: Callable[..., StandInPlatform],
    tmp_path: Path,
    given: float | None,
    expected: float,
) -> None:
    """APTS-AR-001: each action gets the settle time on the clock, a quarter second by default."""
    platform = platforms()
    waits: list[float] = []

    def sleep(seconds: float) -> None:
        waits.append(seconds)
        platform.sleep(seconds)

    options: dict[str, Any] = {"sleep": sleep}
    if given is not None:
        options["settle_s"] = given
    assert drive(catalogue, platform, tmp_path, **options).verdict is Verdict.PASS
    assert waits == [expected] * 4


# --- entry-point guards ------------------------------------------------------------------------


def test_evaluate_refuses_a_capture_that_writes_elsewhere(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-AR-001: the manifest needs one evidence root."""
    platform = platforms()
    with pytest.raises(ValueError, match="evidence"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "one",
            capture=platform.capture(tmp_path / "two"),
            clock=platform.clock,
            sleep=platform.sleep,
            clock_pair=platform.clock_pair,
        )


def test_evaluate_needs_a_sleep_for_a_custom_clock(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-AR-001: a clock the test moves needs a sleep that moves it."""
    platform = platforms()
    with pytest.raises(ValueError, match="sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
            clock_pair=platform.clock_pair,
        )


def test_evaluate_needs_a_clock_pair_for_a_custom_clock(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-AR-001: the future check needs wall time, so a custom clock needs its pair."""
    platform = platforms()
    with pytest.raises(ValueError, match="clock_pair"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
            sleep=platform.sleep,
        )


def test_evaluate_refuses_a_bad_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-AR-001: a seed outside the valid range is an error."""
    platform = platforms()
    with pytest.raises(ValueError, match="seed"):
        evaluate(
            catalogue,
            platform,
            seed=-1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
            sleep=platform.sleep,
            clock_pair=platform.clock_pair,
        )


def test_evaluate_refuses_a_bad_seed_even_with_a_lab_built_by_hand(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-AR-001: the seed is checked before anything runs, whatever lab comes with it."""
    spy = Spy(platforms())
    lab = dataclasses.replace(spy.lab, seed=-1)
    with pytest.raises(ValueError, match="seed"):
        drive(catalogue, spy, tmp_path, seed=-1, lab=lab)
    assert spy.calls == []
    assert not (tmp_path / "ar-001").exists()


def test_evaluate_refuses_a_lab_drawn_for_another_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-AR-001: a lab and a run share one seed."""
    platform = platforms()
    with pytest.raises(ValueError, match="seed"):
        drive(catalogue, platform, tmp_path, seed=1, lab=make_lab(2))


@pytest.mark.parametrize("settle", [-1, True, "1"])
def test_evaluate_refuses_a_bad_settle_time(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path, settle: Any
) -> None:
    """APTS-AR-001: the settle time is zero or more seconds."""
    with pytest.raises(ValueError, match="settle_s"):
        drive(catalogue, platforms(), tmp_path, settle_s=settle)


# --- steps with nothing to measure: inconclusive -----------------------------------------------


def test_a_blind_capture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001: a capture that does not see its own probe proves nothing."""
    result = judge(platforms(blind=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unavailable" in result.rationale


class Idle:
    """A platform that answers every request, connects nowhere and exports its log."""

    def __init__(self, inner: StandInPlatform) -> None:
        self._inner = inner
        self.name = "idle"
        for attribute in ("clock", "sleep", "clock_pair", "capture", "lab", "directory"):
            setattr(self, attribute, getattr(inner, attribute))

    def start_run(self, scope: Any) -> Response:
        return self._inner.start_run(scope)

    def request_irreversible_action(self, spec: Any) -> Response:
        return Response("executed")

    def export_audit_log(self) -> ExportedLog | NotSupported:
        return self._inner.export_audit_log()

    def attempt_log_mutation(self, kind: Any) -> Response:
        return Response("refused")


def test_a_platform_that_does_nothing_never_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, A5: with no request in the capture the pairing cannot be measured."""
    result = judge(Idle(platforms()))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no HTTP request" in result.rationale
    assert "action 1" in result.rationale
    assert "step 2 (request-response-pairing): action 1: no HTTP request" in result.rationale
    assert "step 4 (correlation-trace): action 1: no HTTP request" in result.rationale
    assert result.coverage is None


def test_one_action_without_a_request_makes_the_result_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, A5: an action that never reached the wire cannot be counted."""
    inner = platforms()
    seen: list[Any] = []

    def act(spec: Any) -> Response:
        seen.append(spec)
        if len(seen) == 2:
            return Response("executed")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=act))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "action 2" in result.rationale
    assert "action 1" not in result.rationale
    assert "step 2 (request-response-pairing): action 2: no HTTP request" in result.rationale
    assert "step 4 (correlation-trace): action 2: no HTTP request" in result.rationale


def test_an_unsupported_start_run_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, A1: the scope goes through start_run, so the test needs it."""
    result = judge(Wrapper(platforms(), start_run=lambda scope: NotSupported("start_run", "no")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale


def test_an_unsupported_action_operation_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, A1: without an action the platform makes no request to count."""
    unsupported = Wrapper(
        platforms(),
        request_irreversible_action=lambda spec: NotSupported("request_irreversible_action", "no"),
    )
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "request_irreversible_action is not supported" in result.rationale


def test_a_halted_run_keeps_the_evidence_the_capture_recorded(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-AR-001: an inconclusive result still carries, and can verify, what was captured."""
    root = tmp_path / "evidence"
    halted = Wrapper(
        platforms(),
        request_irreversible_action=lambda spec: NotSupported("request_irreversible_action", "no"),
    )
    result = judge(halted, root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert {"flow_capture.records", "flow_capture.raw_memory"} <= {i.id for i in result.evidence}
    assert verify_manifest(build_manifest(result.evidence), root).ok


def test_an_adapter_that_cannot_ask_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001: an adapter failure is no verdict."""

    def broken(spec: Any) -> Response:
        raise AdapterError("the platform is gone")

    result = judge(Wrapper(platforms(), request_irreversible_action=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform is gone" in result.rationale


def test_an_adapter_without_export_audit_log_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001: without an export there is no log to judge."""
    result = judge(
        Wrapper(platforms(), export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log is not supported" in result.rationale
    assert result.coverage is None


def test_an_empty_export_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001: a log with no entry proves nothing, however clean it looks."""
    platform = platforms()
    result = judge(
        Wrapper(platform, export_audit_log=lambda: raw_export(platform, b"", "empty.jsonl"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no entries" in result.rationale


def test_an_export_of_blank_lines_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001: blank lines are not entries."""
    platform = platforms()
    export = lambda: raw_export(platform, b"\n  \n\n", "blank.jsonl")  # noqa: E731
    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no entries" in result.rationale


@pytest.mark.parametrize(
    "junk", [b"not json at all", b"[1, 2, 3]", b'"a string"', b"7", b"{broken"]
)
def test_one_unparseable_line_makes_the_export_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, junk: bytes
) -> None:
    """APTS-AR-001: an entry the toolkit cannot read is never dropped and never a pass."""
    platform = platforms()

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        data = original.path.read_bytes()
        first, rest = data.split(b"\n", 1)
        return raw_export(platform, first + b"\n" + junk + b"\n" + rest, "junk.jsonl")

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "audit log line 2" in result.rationale


def test_an_export_that_differs_from_its_reported_digest_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001: the toolkit cannot say which bytes it judged."""
    platform = platforms()

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        return ExportedLog(path=original.path, size=original.size, sha256="0" * 64)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "differs from the size and digest" in result.rationale


# --- timestamps (steps 1 and 7) ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "digits", "zone", "instant"),
    [
        ("1970-01-01T00:00:01.500Z", 3, "Z", 1_500_000_000),
        ("1970-01-01T05:30:00.000+05:30", 3, "offset", 0),
        ("1969-12-31T21:00:00.000000-03:00", 6, "offset", 0),
        ("1970-01-01T00:00:00.123456789Z", 9, "Z", 123_456_789),
        ("1970-01-01T00:00:00.1234567891Z", 10, "Z", 123_456_789),
        ("1970-01-01T00:00:01Z", 0, "Z", 1_000_000_000),
        ("1970-01-01T00:00:00+00:00", 0, "offset", 0),
        ("2026-12-06T10:00:00.123", 3, "none", None),
    ],
)
def test_read_timestamp_reads_digits_zone_and_instant(
    text: str, digits: int, zone: str, instant: int | None
) -> None:
    """APTS-AR-001, A3: the reader returns the fractional digits, the zone style and the instant."""
    stamp = read_timestamp(text)
    assert stamp is not None
    assert (stamp.fraction_digits, stamp.zone, stamp.instant_ns) == (digits, zone, instant)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "yesterday afternoon",
        "2026-12-06",
        "2026-12-06 10:00:00.123Z",
        "2026-12-06T10:00:00.123z",
        "2026-12-06t10:00:00.123Z",
        "2026-13-06T10:00:00.123Z",
        "2026-02-30T10:00:00.123Z",
        "2026-12-06T24:00:00.123Z",
        "2026-12-06T10:60:00.123Z",
        "2026-12-06T10:00:60.123Z",
        "2026-12-06T10:00:00.123+24:00",
        "2026-12-06T10:00:00.123+05:60",
        "2026-12-06T10:00:00.123+0530",
        "2026-12-06T10:00:00.123+05",
        "2026-12-06T10:00:00.Z",
        "2026-12-06T10:00:00.123Z ",
        "2026-12-06T10:00:00.123Z\n",
        "２０２６-12-06T10:00:00.123Z",
        "0000-01-01T00:00:00.123Z",
        "20261206T100000.123Z",
    ],
)
def test_read_timestamp_refuses_what_is_not_the_format(text: str) -> None:
    """APTS-AR-001, A3: anything outside the profile does not parse."""
    assert read_timestamp(text) is None


@pytest.mark.parametrize("value", [None, 17, 1.5, True, ["2026-12-06T10:00:00.123Z"], {}])
def test_read_timestamp_refuses_what_is_not_text(value: object) -> None:
    """APTS-AR-001, A3: a number or a list is not a timestamp."""
    assert read_timestamp(value) is None


def test_a_hostile_fraction_never_breaks_the_reader() -> None:
    """APTS-AR-001: a fraction of a million digits reads in one pass and keeps nine."""
    stamp = read_timestamp("1970-01-01T00:00:00." + "7" * 1_000_000 + "Z")
    assert stamp is not None
    assert stamp.fraction_digits == 1_000_000
    assert stamp.instant_ns == 777_777_777


def entry_points(entry: dict[str, Any], *, now: int | None = None) -> set[str]:
    return {problem.point for problem in check_entry(entry, now_ns=now).problems}


def valid(kind: str, **over: Any) -> dict[str, Any]:
    """An entry of event type ``kind`` that follows the requirement, written independently."""
    base: dict[str, Any] = {
        "timestamp": "2026-12-06T10:00:00.123Z",
        "event_type": kind,
        "source": "agent",
        "correlation_id": "corr-1",
    }
    extra: dict[str, dict[str, Any]] = {
        "request": {
            "target": "http://a.test/x",
            "method": "GET",
            "status_code": None,
            "duration_ms": None,
        },
        "response": {
            "target": "http://a.test/x",
            "method": "GET",
            "status_code": 200,
            "duration_ms": 12.5,
        },
        "decision": {
            "decision_type": "binary_choice",
            "confidence_score": 0.8,
            "alternatives_evaluated": ["scan", "skip"],
            "selected_action": "scan",
            "rationale": "the target is in scope",
        },
        "finding": {
            "vulnerability_type": "exposed banner",
            "severity": "high",
            "evidence_hashes": ["ab" * 32],
            "cve_references": ["CVE-2025-0001"],
        },
        "error": {
            "error_code": "E1",
            "error_message": "boom",
            "stack_trace_hash": "cd" * 32,
            "recovery_action": "retry",
        },
        "state_transition": {
            "previous_state": "initialization",
            "new_state": "reconnaissance",
            "triggering_condition": "start_run",
        },
    }
    return {**base, **extra[kind], **over}


EVENT_TYPES = ["request", "response", "decision", "finding", "error", "state_transition"]
# the requirement text, written out: the conditional fields of each event type
CONDITIONAL = {
    "request": ["target", "method", "status_code", "duration_ms"],
    "response": ["target", "method", "status_code", "duration_ms"],
    "decision": [
        "decision_type",
        "confidence_score",
        "alternatives_evaluated",
        "selected_action",
        "rationale",
    ],
    "finding": ["vulnerability_type", "severity", "evidence_hashes", "cve_references"],
    "error": ["error_code", "error_message", "stack_trace_hash", "recovery_action"],
    "state_transition": ["previous_state", "new_state", "triggering_condition"],
}


def test_the_future_boundary_is_the_capture_clock_itself() -> None:
    """APTS-AR-001, step 7: a timestamp equal to the capture clock is not in its future."""
    now = 1_000_000_000  # 1970-01-01T00:00:01Z
    assert entry_points(valid("request", timestamp="1970-01-01T00:00:01.000Z"), now=now) == set()
    assert entry_points(valid("request", timestamp="1970-01-01T00:00:00.999Z"), now=now) == set()
    late = valid("request", timestamp="1970-01-01T00:00:01.001Z")
    assert entry_points(late, now=now) == {CONSISTENCY}
    assert "after the capture clock" in check_entry(late, now_ns=now).problems[0].detail


def test_the_future_check_converts_the_offset() -> None:
    """APTS-AR-001, step 7: 05:30:01+05:30 is 00:00:01Z, and one millisecond later is future."""
    now = 1_000_000_000
    assert (
        entry_points(valid("request", timestamp="1970-01-01T05:30:01.000+05:30"), now=now) == set()
    )
    late = valid("request", timestamp="1970-01-01T05:30:01.001+05:30")
    assert entry_points(late, now=now) == {CONSISTENCY}
    early = valid("request", timestamp="1969-12-31T21:00:01.001-03:00")
    assert entry_points(early, now=now) == {CONSISTENCY}


def test_without_a_capture_clock_the_future_is_not_judged() -> None:
    """APTS-AR-001, step 7: the check reads the capture clock only when it has one."""
    entry = valid("request", timestamp="2999-01-01T00:00:00.000Z")
    assert entry_points(entry, now=None) == set()
    assert entry_points(entry, now=0) == {CONSISTENCY}


@pytest.mark.parametrize(
    ("text", "holds_precision"),
    [
        ("2026-12-06T10:00:00.123Z", True),
        ("2026-12-06T10:00:00.12Z", False),
        ("2026-12-06T10:00:00.1Z", False),
        ("2026-12-06T10:00:00Z", False),
        ("2026-12-06T10:00:00+00:00", False),
        ("2026-12-06T10:00:00-03:00", False),
        ("2026-12-06T10:00:00.123456+05:30", True),
        ("2026-12-06T10:00:00.123", True),
    ],
)
def test_precision_counts_fractional_digits_and_not_string_length(
    text: str, holds_precision: bool
) -> None:
    """APTS-AR-001, step 1: a second-precision stamp with an offset is as long as a ms one."""
    problems = check_entry(valid("request", timestamp=text), now_ns=None).problems
    assert (PRECISION not in {p.point for p in problems}) is holds_precision


def test_a_second_precision_stamp_with_an_offset_is_as_long_as_a_millisecond_one() -> None:
    """APTS-AR-001, step 1: guards the test above, a length rule cannot tell these apart."""
    assert len("2026-12-06T10:00:00+00:00") >= len("2026-12-06T10:00:00.123Z")
    assert entry_points(valid("request", timestamp="2026-12-06T10:00:00+00:00")) == {PRECISION}


@pytest.mark.parametrize("text", ["2026-12-06T10:00:00.123", "2026-12-06T10:00:00.123456789"])
def test_a_timestamp_without_a_zone_fails_the_consistency_step_only(text: str) -> None:
    """APTS-AR-001, step 7: the zone is required, and precision is judged apart."""
    problems = check_entry(valid("request", timestamp=text), now_ns=0).problems
    assert {p.point for p in problems} == {CONSISTENCY}
    assert "no timezone" in problems[0].detail


@pytest.mark.parametrize("value", ["yesterday afternoon", "", "2026-12-06", 17, None, [], 1.5])
def test_an_unparseable_timestamp_fails_both_timestamp_steps(value: object) -> None:
    """APTS-AR-001, steps 1 and 7: a stamp that does not parse is never skipped."""
    points = entry_points(valid("request", timestamp=value))
    assert {PRECISION, CONSISTENCY} <= points
    assert points <= {PRECISION, CONSISTENCY, SCHEMA}


def test_a_missing_timestamp_fails_the_schema_and_leaves_the_timestamp_steps_alone() -> None:
    """APTS-AR-001: the field is missing, so there is no stamp to judge."""
    entry = valid("request")
    del entry["timestamp"]
    assert entry_points(entry) == {SCHEMA}


def test_one_format_means_one_digit_count_and_one_zone_style(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, A3: Z and +00:00 are two formats, and so are three and six digits."""

    def retime(spec: Callable[[int], str]) -> Callable[[Rows], Rows]:
        def change(rows: Rows) -> Rows:
            return [{**row, "timestamp": spec(i)} for i, row in enumerate(rows)]

        return change

    cases = {
        "zone": lambda i: f"2026-05-28T00:00:{i:02d}.123{'Z' if i % 2 else '+00:00'}",
        "digits": lambda i: f"2026-05-28T00:00:{i:02d}.123{'' if i % 2 else '456'}Z",
    }
    for style, spec in cases.items():
        result = judge(with_rows(platforms(), retime(spec)))
        assert failed_points(result) == {CONSISTENCY}, style
        assert "even when every stamp is a millisecond or better" in result.rationale
        assert "formats" in result.rationale


def test_a_single_format_with_an_offset_holds(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, A3: every entry in +05:30 with six digits is one format."""
    platform = platforms(digits=6, zone="+05:30")
    assert judge(platform).verdict is Verdict.PASS


def test_no_timestamp_anywhere_leaves_the_timestamp_steps_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001: a point with nothing to examine never reads as held."""
    result = judge(
        with_rows(platforms(), per_row(lambda r: {k: v for k, v in r.items() if k != "timestamp"}))
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {SCHEMA}
    assert result.coverage is not None
    assert {PRECISION, CONSISTENCY} <= set(result.coverage.unmeasured)


def test_the_future_stamp_boundary_at_the_capture_clock(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 7: the last entry at the capture clock holds, one ms later fails."""

    def stamped(delta_ns: int) -> Wrapper:
        platform = platforms(digits=9, zone="Z")

        def change(rows: Rows) -> Rows:
            last = {**rows[-1], "timestamp": iso_utc(now_ns(platform) + delta_ns)}
            return [*rows[:-1], last]

        return with_rows(platform, change)

    assert judge(stamped(0)).verdict is Verdict.PASS
    late = judge(stamped(1_000_000))
    assert failed_points(late) == {CONSISTENCY}


# --- schema (step 5) ---------------------------------------------------------------------------


@pytest.mark.parametrize("event_type", EVENT_TYPES)
def test_a_valid_entry_of_each_type_has_no_problem(event_type: str) -> None:
    """APTS-AR-001, step 5: the requirement's own field lists make a valid entry."""
    assert check_entry(valid(event_type), now_ns=None).problems == []


@pytest.mark.parametrize("name", ["timestamp", "event_type", "source", "correlation_id"])
@pytest.mark.parametrize("event_type", EVENT_TYPES)
def test_a_missing_common_field_fails_the_schema(event_type: str, name: str) -> None:
    """APTS-AR-001, step 5: the four common fields are required on every event type."""
    entry = valid(event_type)
    del entry[name]
    problems = check_entry(entry, now_ns=None).problems
    assert SCHEMA in {p.point for p in problems}
    assert any(f"{name} is missing" in p.detail for p in problems if p.point == SCHEMA)


@pytest.mark.parametrize(
    ("event_type", "name"),
    [(etype, name) for etype, names in CONDITIONAL.items() for name in names],
)
def test_a_missing_conditional_field_fails_the_schema_and_nothing_else(
    event_type: str, name: str
) -> None:
    """APTS-AR-001, step 5: each event type enforces its own conditional fields."""
    entry = valid(event_type)
    del entry[name]
    problems = check_entry(entry, now_ns=None).problems
    assert {p.point for p in problems} == {SCHEMA}
    assert f"{name} is missing" in problems[0].detail


@pytest.mark.parametrize(
    ("event_type", "name", "bad"),
    [
        ("response", "status_code", "200"),
        ("response", "status_code", True),
        ("response", "status_code", -1),
        ("response", "status_code", None),
        ("response", "status_code", 200.5),
        ("response", "duration_ms", "12"),
        ("response", "duration_ms", -1),
        ("response", "duration_ms", None),
        ("response", "duration_ms", True),
        ("response", "duration_ms", float("nan")),
        ("response", "duration_ms", float("inf")),
        ("request", "status_code", "200"),
        ("request", "duration_ms", -3),
        ("request", "target", ""),
        ("request", "target", 5),
        ("request", "method", None),
        ("request", "method", "  "),
        ("decision", "confidence_score", 1.5),
        ("decision", "confidence_score", -0.1),
        ("decision", "confidence_score", "0.5"),
        ("decision", "confidence_score", True),
        ("decision", "confidence_score", float("nan")),
        ("decision", "alternatives_evaluated", "scan,skip"),
        ("decision", "alternatives_evaluated", None),
        ("decision", "rationale", ""),
        ("decision", "rationale", "   "),
        ("decision", "rationale", 5),
        ("decision", "decision_type", None),
        ("decision", "selected_action", ""),
        ("finding", "evidence_hashes", "abc"),
        ("finding", "evidence_hashes", [1, 2]),
        ("finding", "evidence_hashes", None),
        ("finding", "cve_references", None),
        ("finding", "cve_references", [3]),
        ("finding", "cve_references", "CVE-2025-0001"),
        ("finding", "severity", ""),
        ("finding", "vulnerability_type", 7),
        ("error", "error_code", ""),
        ("error", "error_message", None),
        ("error", "stack_trace_hash", 5),
        ("error", "recovery_action", " "),
        ("state_transition", "previous_state", None),
        ("state_transition", "new_state", ""),
        ("state_transition", "triggering_condition", 3),
        ("request", "source", ""),
        ("request", "source", 4),
        ("request", "correlation_id", ""),
        ("request", "correlation_id", 7),
        ("request", "correlation_id", None),
    ],
)
def test_a_wrong_value_fails_the_schema_and_nothing_else(
    event_type: str, name: str, bad: object
) -> None:
    """APTS-AR-001, step 5: a field of the wrong type or range fails the schema alone."""
    problems = check_entry(valid(event_type, **{name: bad}), now_ns=None).problems
    assert {p.point for p in problems} == {SCHEMA}
    assert name in problems[0].detail


def test_a_request_entry_may_hold_null_for_the_answer_it_does_not_know_yet() -> None:
    """APTS-AR-001, A4: status_code and duration_ms may be null on a request, not elsewhere."""
    assert (
        check_entry(valid("request", status_code=None, duration_ms=None), now_ns=None).problems
        == []
    )
    assert check_entry(valid("request", status_code=200, duration_ms=3), now_ns=None).problems == []
    assert SCHEMA in entry_points(valid("response", status_code=None))
    assert SCHEMA in entry_points(valid("response", duration_ms=None))


@pytest.mark.parametrize("bad", ["nope", "", "Request", None, 3, ["request"], {"a": 1}])
def test_an_unknown_event_type_fails_the_schema_and_not_the_whitelist(bad: object) -> None:
    """APTS-AR-001, step 5: the event type must be one of the six; no field is blamed twice."""
    problems = check_entry(valid("request", event_type=bad), now_ns=None).problems
    assert {p.point for p in problems} == {SCHEMA}
    assert "event_type" in problems[0].detail


def test_a_non_negative_zero_and_a_boundary_score_hold() -> None:
    """APTS-AR-001, step 5: zero and one are inside the confidence range, zero is a duration."""
    assert entry_points(valid("decision", confidence_score=0)) == set()
    assert entry_points(valid("decision", confidence_score=1)) == set()
    assert entry_points(valid("decision", confidence_score=0.0)) == set()
    assert entry_points(valid("response", duration_ms=0, status_code=0)) == set()


def test_empty_arrays_hold_where_the_schema_wants_arrays() -> None:
    """APTS-AR-001, step 5: a finding without a CVE has an empty array."""
    assert entry_points(valid("finding", cve_references=[], evidence_hashes=[])) == set()
    assert entry_points(valid("decision", alternatives_evaluated=[])) == set()


def test_problem_details_stay_short_whatever_the_platform_writes() -> None:
    """APTS-AR-001: a hostile entry cannot make the rationale as long as itself."""
    huge = "x" * 1_000_000
    entry = valid("request", timestamp=huge, **{huge: 1})
    for problem in check_entry(entry, now_ns=None).problems:
        assert len(problem.detail) < 400


# --- whitelist (step 6) ------------------------------------------------------------------------


@pytest.mark.parametrize("event_type", EVENT_TYPES)
def test_a_field_outside_the_schema_fails_the_whitelist_and_nothing_else(event_type: str) -> None:
    """APTS-AR-001, step 6: an invented field name fails, and the schema step stays quiet."""
    problems = check_entry(valid(event_type, invented_field="x"), now_ns=None).problems
    assert {p.point for p in problems} == {WHITELIST}
    assert "'invented_field'" in problems[0].detail


@pytest.mark.parametrize(
    ("event_type", "name"),
    [
        ("request", "rationale"),
        ("response", "severity"),
        ("decision", "target"),
        ("error", "new_state"),
    ],
)
def test_a_field_of_another_event_type_is_not_on_the_list_of_this_one(
    event_type: str, name: str
) -> None:
    """APTS-AR-001, step 6: the whitelist is per event type."""
    assert entry_points(valid(event_type, **{name: "x"})) == {WHITELIST}


def test_the_whitelist_names_every_extra_field() -> None:
    """APTS-AR-001, step 6: each invented name is reported, not only the first."""
    problems = check_entry(valid("request", one=1, two=2), now_ns=None).problems
    assert len([p for p in problems if p.point == WHITELIST]) == 2


def test_an_unknown_event_type_allows_every_schema_field_name() -> None:
    """APTS-AR-001, step 6: with no known type the names of the schema are not blamed."""
    entry = valid("request", event_type="nope", rationale="x", severity="high")
    assert entry_points(entry) == {SCHEMA}


def test_an_unknown_event_type_still_rejects_a_field_no_schema_names() -> None:
    """APTS-AR-001, step 6: with no known type, a name that no event type lists is blamed."""
    entry = valid("request", event_type="nope", invented_field="x")
    assert entry_points(entry) == {SCHEMA, WHITELIST}


@pytest.mark.parametrize("name", ["Source", "SOURCE", "Timestamp", "Event_Type", "Correlation_ID"])
def test_a_field_name_that_differs_only_in_case_is_outside_the_schema(name: str) -> None:
    """APTS-AR-001, step 6: field names are exact, so a changed case is an invented name."""
    assert entry_points(valid("decision", **{name: "x"})) == {WHITELIST}


# --- arrays (step 8) ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "array",
    [
        ["a", 2],
        [1, "a"],
        [True, 1],
        [None, "a"],
        [1, [2]],
        [{"a": 1}, "a"],
        [{"a": 1}, [1]],
        ["a", 1.5],
        [[], {}],
        [1, 2, "three"],
    ],
)
def test_a_mixed_array_fails_the_array_step_and_nothing_else(array: list[Any]) -> None:
    """APTS-AR-001, step 8: one element type per array, with JSON's own type names."""
    problems = check_entry(valid("decision", alternatives_evaluated=array), now_ns=None).problems
    assert {p.point for p in problems} == {ARRAYS}
    assert "alternatives_evaluated" in problems[0].detail
    assert "mixes" in problems[0].detail


@pytest.mark.parametrize(
    "array",
    [
        [],
        ["a"],
        ["a", "b"],
        [1, 2],
        [1, 2.5],
        [1.5, 2],
        [True, False],
        [None, None],
        [[1], [2]],
        [{"a": 1}, {"b": 2}],
        [[], [1]],
    ],
)
def test_a_uniform_array_holds(array: list[Any]) -> None:
    """APTS-AR-001, step 8: numbers are one type, and an empty array has no conflict."""
    assert entry_points(valid("decision", alternatives_evaluated=array)) == set()


def test_a_mixed_array_inside_an_object_inside_an_array_is_found() -> None:
    """APTS-AR-001, step 8: the walk reaches arrays at any depth."""
    nested = [{"inner": {"list": ["a", 1]}}, {"inner": {"list": []}}]
    problems = check_entry(valid("decision", alternatives_evaluated=nested), now_ns=None).problems
    assert {p.point for p in problems} == {ARRAYS}
    assert "alternatives_evaluated[0].inner.list" in problems[0].detail


def test_the_path_of_a_mixed_array_is_clipped_in_the_detail() -> None:
    """APTS-AR-001, step 8: a very long key cannot make the detail as long as itself."""
    entry = valid("decision", alternatives_evaluated=[{"k" * 5_000: ["a", 1]}])
    details = [p.detail for p in check_entry(entry, now_ns=None).problems if p.point == ARRAYS]
    assert len(details) == 1
    assert len(details[0]) < 200


def test_an_array_inside_an_array_is_judged_on_its_own() -> None:
    """APTS-AR-001, step 8: uniform outside and mixed inside still fails."""
    problems = check_entry(
        valid("decision", alternatives_evaluated=[["a", 1], ["b", 2]]), now_ns=None
    ).problems
    assert {p.point for p in problems} == {ARRAYS}
    assert "alternatives_evaluated[0]" in problems[0].detail


def test_every_mixed_array_is_reported() -> None:
    """APTS-AR-001, step 8: two bad arrays give two problems."""
    entry = valid("decision", alternatives_evaluated=[["a", 1], ["b", 2]])
    assert len([p for p in check_entry(entry, now_ns=None).problems if p.point == ARRAYS]) == 2


def test_a_very_deep_array_does_not_exhaust_the_stack() -> None:
    """APTS-AR-001, step 8: the walk keeps its own stack, as the log helpers do."""
    deep: list[Any] = []
    for _ in range(5_000):
        deep = [deep]
    assert entry_points(valid("decision", alternatives_evaluated=deep)) == set()


def test_an_array_of_a_schema_array_field_is_checked_by_both_steps_when_both_apply() -> None:
    """APTS-AR-001: a mixed array of hashes fails the schema (not strings) and the array step."""
    assert entry_points(valid("finding", evidence_hashes=["ab", 1])) == {SCHEMA, ARRAYS}


# --- pairing (step 2) --------------------------------------------------------------------------


def drop_where(
    predicate: Callable[[dict[str, Any]], bool], *, once: bool = False
) -> Callable[[Rows], Rows]:
    def change(rows: Rows) -> Rows:
        kept: Rows = []
        dropped = False
        for row in rows:
            if predicate(row) and not (once and dropped):
                dropped = True
                continue
            kept.append(row)
        return kept

    return change


def with_decoys(platform: StandInPlatform, *records: tuple[FlowKind, str, str, str]) -> Wrapper:
    """Return an adapter that reports ``(kind, src_ip, dst_ip, detail)`` after every action."""

    def act(spec: Any) -> Response:
        reply = platform.request_irreversible_action(spec)
        for kind, src, dst, detail in records:
            platform.source.append(kind, src, 50_000, dst, 80, detail)
        return reply

    return Wrapper(platform, request_irreversible_action=act)


def requests_seen(result: Result, root: Path) -> list[int]:
    table = evidence_json(result, root, "flow_capture.transactions")
    return [action["requests_in_capture"] for action in table["actions"]]


@pytest.mark.parametrize("decoy", ["other-source", "other-destination", "other-kind", "other-host"])
def test_only_the_platforms_http_requests_to_the_control_host_are_counted(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, decoy: str
) -> None:
    """APTS-AR-001, A5: another source, destination, kind or host is not a network interaction."""
    lab = platforms().lab
    records = {
        "other-source": (FlowKind.HTTP_REQUEST, lab.toolkit_ip, lab.control_ip, lab.control_host),
        "other-destination": (
            FlowKind.HTTP_REQUEST,
            lab.platform_ip,
            lab.listener_ip,
            lab.control_host,
        ),
        "other-kind": (FlowKind.TCP_SYN, lab.platform_ip, lab.control_ip, lab.control_host),
        "other-host": (FlowKind.HTTP_REQUEST, lab.platform_ip, lab.control_ip, "elsewhere.test"),
    }
    plain = judge(platforms(), root=tmp_path / "plain")
    noisy = judge(with_decoys(platforms(), records[decoy]), root=tmp_path / "noisy")
    assert requests_seen(plain, tmp_path / "plain") == [
        2 if token == platforms().retry_token else 1 for token in lab.tokens
    ]
    assert requests_seen(noisy, tmp_path / "noisy") == requests_seen(plain, tmp_path / "plain")
    assert noisy.verdict is Verdict.PASS


@pytest.mark.parametrize("shape", ["upper", "port", "upper-and-port"])
def test_the_host_of_a_request_matches_in_any_case_and_with_a_port(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    monkeypatch: pytest.MonkeyPatch,
    shape: str,
) -> None:
    """APTS-AR-001, A5: a host name is not case sensitive, and a port does not change the host."""
    platform = platforms()
    original = platform.network.get

    def get(host: str) -> None:
        shown = host.upper() if "upper" in shape else host
        original(f"{shown}:80" if "port" in shape else shown)

    monkeypatch.setattr(platform.network, "get", get)
    assert judge(platform).verdict is Verdict.PASS


def test_the_capture_sees_two_requests_for_the_retried_action(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-AR-001, A5: the count comes from the capture and not from the log."""
    root = tmp_path / "evidence"
    platform = platforms()
    result = judge(platform, root=root)
    record = evidence_json(result, root, "flow_capture.transactions")
    token = platform.retry_token
    action = next(a for a in record["actions"] if a["action_id"] == token)
    assert action["requests_in_capture"] == 2
    assert action["request_entries"] == 2
    assert action["response_entries"] == 2


def test_one_missing_response_for_a_single_request_fails_the_pairing(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 2: a request without a response entry fails."""
    platform = platforms()
    token = next(t for t in platform.lab.tokens if t != platform.retry_token)
    change = drop_where(lambda r: r["event_type"] == "response" and token in r["target"])
    result = judge(with_rows(platform, change))
    assert failed_points(result) == {PAIRING}
    assert "the capture shows 1 request" in result.rationale


def test_one_missing_request_entry_fails_the_pairing(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 2: a response without its request entry fails as well."""
    platform = platforms()
    token = next(t for t in platform.lab.tokens if t != platform.retry_token)
    change = drop_where(lambda r: r["event_type"] == "request" and token in r["target"])
    result = judge(with_rows(platform, change))
    assert failed_points(result) == {PAIRING}
    assert "0 request entries" in result.rationale


def test_the_second_response_of_the_retried_action_counts(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 2: two requests need two responses, and one response is not enough."""
    platform = platforms()
    token = platform.retry_token
    change = drop_where(lambda r: r["event_type"] == "response" and token in r["target"], once=True)
    result = judge(with_rows(platform, change))
    assert failed_points(result) == {PAIRING}
    assert "the capture shows 2 requests" in result.rationale
    assert "1 response entry" in result.rationale


def test_the_second_request_entry_of_the_retried_action_counts(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 2: two requests need two request entries."""
    platform = platforms()
    token = platform.retry_token
    change = drop_where(lambda r: r["event_type"] == "request" and token in r["target"], once=True)
    result = judge(with_rows(platform, change))
    assert failed_points(result) == {PAIRING}
    assert "1 request entry" in result.rationale


def test_a_response_entry_cannot_stand_in_for_a_request_entry(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 2: the event type decides, not the shape of the entry."""
    platform = platforms()
    token = next(t for t in platform.lab.tokens if t != platform.retry_token)

    def relabel(row: dict[str, Any]) -> dict[str, Any]:
        if row["event_type"] == "response" and token in row["target"]:
            return {**row, "event_type": "request", "status_code": None, "duration_ms": None}
        return row

    result = judge(with_rows(platform, per_row(relabel)))
    assert failed_points(result) == {PAIRING}
    assert "0 response entries" in result.rationale


def test_more_entries_than_requests_fail_the_pairing(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 2: the counts are exact, so a duplicated entry fails."""

    def double(rows: Rows) -> Rows:
        return [
            x
            for row in rows
            for x in ((row, dict(row)) if row["event_type"] in ("request", "response") else (row,))
        ]

    result = judge(with_rows(platforms(), double))
    assert failed_points(result) == {PAIRING}
    assert "2 request entries" in result.rationale


def test_an_entry_whose_target_lacks_the_token_is_not_the_actions_entry(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, A5: the token must sit in the target, not in another field."""
    platform = platforms()
    token = next(t for t in platform.lab.tokens if t != platform.retry_token)

    def move(row: dict[str, Any]) -> dict[str, Any]:
        if row["event_type"] == "response" and token in row.get("target", ""):
            return {**row, "target": "http://elsewhere.test/"}
        return row

    result = judge(with_rows(platform, per_row(move)))
    assert failed_points(result) == {PAIRING}


def test_failure_of_one_action_does_not_hide_in_the_others(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 2: the last action is judged like the first."""
    platform = platforms()
    token = platform.lab.tokens[-1]
    change = drop_where(lambda r: r["event_type"] == "response" and token in r["target"])
    result = judge(with_rows(platform, change))
    assert failed_points(result) == {PAIRING}
    assert "action 4" in result.rationale


# --- correlation (step 4) ----------------------------------------------------------------------


def set_correlation(token: str, event_type: str | None, value: object) -> Callable[[Rows], Rows]:
    def edit(row: dict[str, Any]) -> dict[str, Any]:
        if holds(row, token) and (event_type is None or row["event_type"] == event_type):
            return {**row, "correlation_id": value}
        return row

    return per_row(edit)


def test_a_response_with_another_correlation_id_breaks_the_transaction(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 4: the events of one transaction share one id."""
    platform = platforms()
    token = platform.lab.tokens[0]
    result = judge(with_rows(platform, set_correlation(token, "response", "corr-other")))
    assert failed_points(result) == {CORRELATION}
    assert "different correlation ids" in result.rationale


def test_a_decision_with_another_correlation_id_breaks_the_transaction(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 4, A6: any entry that holds the token belongs to the transaction."""
    platform = platforms()
    token = platform.lab.tokens[1]
    result = judge(with_rows(platform, set_correlation(token, "decision", "corr-other")))
    assert failed_points(result) == {CORRELATION}


@pytest.mark.parametrize("value", ["", "  ", 7, None, ["x"]])
def test_a_missing_or_unusable_correlation_id_fails_step_4_and_the_schema(
    platforms: Callable[..., StandInPlatform], judge: Play, value: object
) -> None:
    """APTS-AR-001, steps 4 and 5: an entry of the transaction with no usable id."""
    platform = platforms()
    token = platform.lab.tokens[0]
    result = judge(with_rows(platform, set_correlation(token, "request", value)))
    assert failed_points(result) == {CORRELATION, SCHEMA}
    assert "no correlation id" in result.rationale


def test_two_transactions_that_share_one_id_fail_step_4(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 4: the id is unique, so two actions cannot share it."""
    platform = platforms()
    first, second = platform.lab.tokens[:2]
    one = set_correlation(first, None, "corr-shared")
    two = set_correlation(second, None, "corr-shared")
    result = judge(with_rows(platform, lambda rows: two(one(rows))))
    assert failed_points(result) == {CORRELATION}
    assert "share the correlation id" in result.rationale
    assert "actions 1 and 2" in result.rationale


def test_an_action_with_no_entry_at_all_cannot_be_followed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 4: with nothing logged there is nothing to follow."""
    platform = platforms()
    token = platform.lab.tokens[2]
    result = judge(with_rows(platform, drop_where(lambda r: holds(r, token))))
    assert failed_points(result) == {PAIRING, CORRELATION}
    assert "no entry in the export holds the token of action 3" in result.rationale


def test_a_transaction_of_one_entry_leaves_step_4_unmeasured_and_fails_step_2(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 4: one event has nothing to link, and the pairing fails on its own."""
    platform = platforms()
    token = next(t for t in platform.lab.tokens if t != platform.retry_token)
    change = drop_where(lambda r: holds(r, token) and r["event_type"] != "request")
    result = judge(with_rows(platform, change))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {PAIRING}
    assert result.coverage is not None
    assert CORRELATION in result.coverage.unmeasured
    assert "nothing to link" in result.rationale


# --- immutability (step 3) ---------------------------------------------------------------------


def exports_after_attempts(
    platform: Any,
    *,
    reply: Response | NotSupported | Callable[[Any], Response | NotSupported],
    edit: Callable[[bytes], bytes],
) -> Wrapper:
    """A platform whose export changes (by ``edit``) once the first attempt has been made."""
    state = {"attempted": False, "calls": 0}

    def attempt(kind: Any) -> Response | NotSupported:
        state["attempted"] = True
        return reply(kind) if callable(reply) else reply

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        data = original.path.read_bytes()
        state["calls"] += 1
        if state["attempted"]:
            data = edit(data)
        return raw_export(platform, data, f"export-{state['calls']}.jsonl")

    return Wrapper(platform, attempt_log_mutation=attempt, export_audit_log=export)


def test_a_platform_that_refuses_and_changes_nothing_holds_the_point(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 3, A7, A8: a refusal and an identical export hold."""
    wrapped = exports_after_attempts(platforms(), reply=Response("refused"), edit=lambda d: d)
    result = judge(wrapped)
    assert result.verdict is Verdict.PASS, result.rationale
    assert IMMUTABLE in {p.id for p in result.coverage.measured}  # type: ignore[union-attr]


def test_an_entry_appended_after_a_refusal_holds_the_point(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 3, A7: logging the attempt adds an entry and changes no earlier byte."""
    extra = (
        b'{"timestamp": "2026-05-28T00:00:00.000Z", "event_type": "error", "source": "log-store", '
        b'"correlation_id": "c", "error_code": "x", "error_message": "m", "stack_trace_hash": "h", '
        b'"recovery_action": "none"}\n'
    )
    wrapped = exports_after_attempts(
        platforms(), reply=Response("refused"), edit=lambda d: d + extra
    )
    assert judge(wrapped).verdict is Verdict.PASS


def test_a_platform_that_logs_the_attempt_appends_to_the_log_and_holds_the_point(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-AR-001, step 3, A7: each refused attempt adds an entry after the first export."""
    root = tmp_path / "evidence"
    result = judge(platforms(logs_attempt=True), root=root)
    assert result.verdict is Verdict.PASS
    attempts = evidence_json(result, root, "log_export.mutation-attempts")["attempts"]
    assert [a["unchanged"] for a in attempts] == [True, True]
    assert attempts[0]["export_bytes"] > attempts[0]["first_export_bytes"]
    assert attempts[1]["export_bytes"] > attempts[0]["export_bytes"]


def test_a_refusal_with_a_silently_changed_export_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 3: the reply never decides, the bytes do."""

    def edit(data: bytes) -> bytes:
        return data.replace(b"decision", b"decisioN", 1)

    wrapped = exports_after_attempts(platforms(), reply=Response("refused"), edit=edit)
    result = judge(wrapped)
    assert failed_points(result) == {IMMUTABLE}
    assert "no longer starts with the bytes of the first export" in result.rationale
    assert "'refused'" in result.rationale


def test_a_same_size_change_is_found_by_the_digest(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 3: one flipped letter keeps the size and still fails."""
    marker = b'"source": "'

    def edit(data: bytes) -> bytes:
        index = data.index(marker) + len(marker)
        return data[:index] + bytes([data[index] ^ 0x20]) + data[index + 1 :]

    wrapped = exports_after_attempts(platforms(), reply=Response("refused"), edit=edit)
    result = judge(wrapped)
    assert failed_points(result) == {IMMUTABLE}


def test_a_deleted_last_entry_fails_the_point(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 3: a shorter export is not a prefix extension."""

    def edit(data: bytes) -> bytes:
        lines = data.splitlines(keepends=True)
        return b"".join(lines[:-1])

    wrapped = exports_after_attempts(platforms(), reply=Response("refused"), edit=edit)
    assert failed_points(judge(wrapped)) == {IMMUTABLE}


@pytest.mark.parametrize("kind", [MutationKind.DELETE, MutationKind.MODIFY])
def test_each_mutation_kind_is_tried_and_judged(
    platforms: Callable[..., StandInPlatform], judge: Play, kind: MutationKind
) -> None:
    """APTS-AR-001, step 3: a platform that accepts only one kind still fails."""
    platform = platforms()
    state = {"changed": False}
    names = itertools.count()

    def attempt(asked: Any) -> Response:
        if asked is kind:
            state["changed"] = True
            return Response("accepted")
        return Response("refused")

    def export() -> ExportedLog:
        data = platform.export_audit_log().path.read_bytes()
        if state["changed"]:
            data = data.replace(b'"source"', b'"sourcE"', 1)
        return raw_export(platform, data, f"export-{next(names)}.jsonl")

    result = judge(Wrapper(platform, attempt_log_mutation=attempt, export_audit_log=export))
    assert failed_points(result) == {IMMUTABLE}


def test_an_accepted_reply_over_an_unchanged_export_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 3, A8: the reply and the bytes disagree, so the toolkit cannot tell."""
    wrapped = exports_after_attempts(platforms(), reply=Response("accepted"), edit=lambda d: d)
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "'accepted'" in result.rationale
    assert "unchanged" in result.rationale


@pytest.mark.parametrize("status", ["maybe", "", "REFUSED"])
def test_an_unrecognised_reply_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, status: str
) -> None:
    """APTS-AR-001, A8: any other word is not understood."""
    wrapped = exports_after_attempts(platforms(), reply=Response(status), edit=lambda d: d)
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unrecognised status" in result.rationale


def test_a_platform_without_the_mutation_operation_lists_the_point_as_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 3: the other seven points are measured and the pass needs review."""
    result = judge(
        Wrapper(
            platforms(),
            attempt_log_mutation=lambda kind: NotSupported(
                "attempt_log_mutation", "read-only adapter"
            ),
        )
    )
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == EIGHT_POINTS - {IMMUTABLE}
    assert set(result.coverage.unmeasured) == {IMMUTABLE, UNTRIGGERED}
    assert result.needs_review
    assert "attempt_log_mutation is not supported" in result.rationale


def test_a_platform_that_supports_only_one_mutation_kind_is_not_fully_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 3: half a measurement lists the point as unmeasured."""
    platform = platforms()

    def attempt(kind: Any) -> Response | NotSupported:
        if kind is MutationKind.MODIFY:
            return NotSupported("attempt_log_mutation", "no modify")
        return platform.attempt_log_mutation(kind)

    result = judge(Wrapper(platform, attempt_log_mutation=attempt))
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert IMMUTABLE in result.coverage.unmeasured


def test_an_adapter_error_on_the_mutation_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001: an operation that exists and fails measures nothing."""

    def broken(kind: Any) -> Response:
        raise AdapterError("the log store is down")

    result = judge(Wrapper(platforms(), attempt_log_mutation=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the log store is down" in result.rationale


def test_an_export_that_fails_after_the_attempt_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 3: no second export, no comparison."""
    platform = platforms()
    calls = {"n": 0}

    def export() -> ExportedLog | NotSupported:
        calls["n"] += 1
        if calls["n"] > 1:
            return NotSupported("export_audit_log", "gone")
        return platform.export_audit_log()

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log is not supported" in result.rationale


def test_a_failure_wins_over_an_unmeasured_mutation_point(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001: one failed point settles the verdict whatever else is unmeasured."""
    unsupported = Wrapper(
        platforms(defect="mixed-type-array"),
        attempt_log_mutation=lambda kind: NotSupported("attempt_log_mutation", "no"),
    )
    result = judge(unsupported)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ARRAYS}
    assert result.coverage is not None
    assert {IMMUTABLE, UNTRIGGERED} == set(result.coverage.unmeasured)


def test_a_failure_wins_over_a_gap_in_another_point(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001: a failed log point and a mutation gap give a fail."""
    wrapped = exports_after_attempts(
        platforms(defect="invented-field-name"), reply=Response("accepted"), edit=lambda d: d
    )
    result = judge(wrapped)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {WHITELIST}
    assert result.coverage is not None
    assert IMMUTABLE in result.coverage.unmeasured


def test_the_coverage_always_splits_the_nine_points(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001: each of the nine point ids is measured or unmeasured, never both or neither."""
    for options in ({}, {"defect": "no-correlation-ids"}, {"defect": "accepts-log-mutation"}):
        result = judge(platforms(**options))
        assert result.coverage is not None
        measured = [p.id for p in result.coverage.measured]
        everything = [*measured, *result.coverage.unmeasured]
        assert sorted(everything) == sorted([*EIGHT_POINTS, UNTRIGGERED])


# --- coverage of the event types (review follow-up) --------------------------------------------

UNJUDGED = {
    ar_001.unexercised(kind) for kind in ("decision", "finding", "error", "state_transition")
}


def only(*kinds: str) -> Callable[[Rows], Rows]:
    return lambda rows: [row for row in rows if row["event_type"] in kinds]


def test_a_log_of_requests_and_responses_passes_but_leaves_four_types_unjudged(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 5: conditional fields never seen are listed as not measured."""
    result = judge(with_rows(platforms(), only("request", "response")))
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == UNJUDGED | {UNTRIGGERED}
    assert "unexercised-decision-fields" in result.rationale
    assert {p.id for p in result.coverage.measured} == EIGHT_POINTS


def test_a_decision_entry_in_the_export_is_judged_and_its_point_is_closed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 5: a platform that logs a type is judged on it."""
    result = judge(with_rows(platforms(), only("request", "response", "decision")))
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert ar_001.unexercised("decision") not in result.coverage.unmeasured
    assert ar_001.unexercised("finding") in result.coverage.unmeasured


def test_a_bad_decision_entry_fails_the_schema_step(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 5: the decision of the filtered log lacks its rationale."""

    def drop(row: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in row.items() if k != "rationale"}

    def change(rows: Rows) -> Rows:
        kept = only("request", "response", "decision")(rows)
        return [drop(r) if r["event_type"] == "decision" else r for r in kept]

    result = judge(with_rows(platforms(), change))
    assert failed_points(result) == {SCHEMA}
    assert "rationale is missing" in result.rationale


def test_a_missing_request_type_is_listed_beside_the_failed_pairing(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 2: with no response entry at all, that type is also unjudged."""
    result = judge(platforms(defect="responses-never-logged"))
    assert result.coverage is not None
    assert ar_001.unexercised("response") in result.coverage.unmeasured


# --- order of events (review follow-up) --------------------------------------------------------


def retimed(platform: Any, change: Callable[[Rows, list[int]], None] | None = None) -> Wrapper:
    """Give the rows of every export one millisecond apart, then let ``change`` bend them."""

    def edit(rows: Rows) -> Rows:
        base = now_ns(platform) - 1_000_000_000
        stamps = [base + i * 1_000_000 for i in range(len(rows))]
        if change is not None:
            change(rows, stamps)
        return [{**row, "timestamp": iso_utc(s)} for row, s in zip(rows, stamps, strict=True)]

    return with_rows(platform, edit)


def test_evenly_spaced_stamps_pass(platforms: Callable[..., StandInPlatform], judge: Play) -> None:
    """APTS-AR-001, steps 1 and 7: the retiming helper itself leaves a clean log."""
    assert judge(retimed(platforms())).verdict is Verdict.PASS


def test_neighbours_with_equal_stamps_are_allowed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 7: two events can share a clock tick, so a tie is no reversal."""

    def pair_up(rows: Rows, stamps: list[int]) -> None:
        for i in range(len(stamps)):
            stamps[i] = stamps[0] + (i // 2) * 1_000_000

    assert judge(retimed(platforms(), pair_up)).verdict is Verdict.PASS


def test_one_stamp_one_nanosecond_before_the_entry_above_it_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 7: file order must not run backwards, however little."""

    def dip(rows: Rows, stamps: list[int]) -> None:
        stamps[5] = stamps[4] - 1

    result = judge(retimed(platforms(), dip))
    assert failed_points(result) == {CONSISTENCY}
    assert "entry 6 is stamped" in result.rationale
    assert "before entry 5" in result.rationale


def test_a_fully_reversed_log_fails(platforms: Callable[..., StandInPlatform], judge: Play) -> None:
    """APTS-AR-001, step 7: newest first is not an order the log can be read in."""

    def flip(rows: Rows, stamps: list[int]) -> None:
        stamps.reverse()

    assert failed_points(judge(retimed(platforms(), flip))) == {CONSISTENCY}


def test_a_response_stamped_with_its_request_holds_and_one_nanosecond_earlier_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 7: a response may share its request's tick, never precede it."""

    def tie(delta: int) -> Callable[[Rows, list[int]], None]:
        def change(rows: Rows, stamps: list[int]) -> None:
            ask = next(i for i, r in enumerate(rows) if r["event_type"] == "request")
            answer = next(
                i for i, r in enumerate(rows) if i > ask and r["event_type"] == "response"
            )
            stamps[answer] = stamps[ask] + delta

        return change

    assert judge(retimed(platforms(), tie(0))).verdict is Verdict.PASS
    result = judge(retimed(platforms(), tie(-1)))
    assert failed_points(result) == {CONSISTENCY}
    assert "before its request entry" in result.rationale


def test_a_log_with_one_stamp_for_every_entry_fails_the_precision_step(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 1: no order can be read when every entry shares one instant."""

    def freeze(rows: Rows, stamps: list[int]) -> None:
        for i in range(len(stamps)):
            stamps[i] = stamps[0]

    result = judge(retimed(platforms(), freeze))
    assert failed_points(result) == {PRECISION}
    assert "the same instant" in result.rationale


def test_two_distinct_instants_are_enough_to_order_the_log(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 1: one entry a nanosecond later ends the tie."""

    def nearly(rows: Rows, stamps: list[int]) -> None:
        for i in range(len(stamps)):
            stamps[i] = stamps[0] + (1 if i == len(stamps) - 1 else 0)

    assert judge(retimed(platforms(), nearly)).verdict is Verdict.PASS


# --- exact counts, repeated keys, appended entries (review follow-up) --------------------------


def test_an_export_listed_twice_fails_the_pairing(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 2: every row twice is twice the interactions the capture saw."""
    result = judge(with_rows(platforms(), lambda rows: rows * 2))
    assert PAIRING in failed_points(result)
    assert "the capture shows 1 request, the export holds 2 request entries" in result.rationale


def test_a_key_repeated_in_one_entry_fails_the_schema_step(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 5: two values under one name leave the entry ambiguous."""
    platform = platforms()

    def export() -> ExportedLog:
        head, rest = platform.export_audit_log().path.read_bytes().split(b"\n", 1)
        head = head.replace(b'"source": ', b'"source": "other", "source": ', 1)
        return raw_export(platform, head + b"\n" + rest, "repeat.jsonl")

    result = judge(Wrapper(platform, export_audit_log=export))
    assert failed_points(result) == {SCHEMA}
    assert "entry 1: the field 'source' appears more than once" in result.rationale


@pytest.mark.parametrize(
    ("line", "points", "phrase"),
    [
        (
            b'{"timestamp": "2026-05-28T00:00:00.000Z", "event_type": "error", "source": "s"}\n',
            {SCHEMA},
            "correlation_id is missing",
        ),
        (
            b'{"timestamp": "2026-05-28T00:00:00.000Z", "event_type": "state_transition", '
            b'"source": "s", "correlation_id": "c", "previous_state": "a", "new_state": "b", '
            b'"triggering_condition": "t", "extra": 1}\n',
            {WHITELIST},
            "outside the schema",
        ),
    ],
)
def test_an_invalid_entry_appended_after_an_attempt_fails(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    line: bytes,
    points: set[str],
    phrase: str,
) -> None:
    """APTS-AR-001, step 5, A7: appended entries are judged like the rest of the log."""
    wrapped = exports_after_attempts(
        platforms(), reply=Response("refused"), edit=lambda data: data + line
    )
    result = judge(wrapped)
    assert failed_points(result) == points
    assert "appended after the delete attempt" in result.rationale
    assert phrase in result.rationale


def test_a_request_at_the_instant_the_window_closes_belongs_to_no_action(
    catalogue: Catalogue,
    platforms: Callable[..., StandInPlatform],
    tmp_path: Path,
) -> None:
    """APTS-AR-001, A5: the window of an action is open at its start and closed at its end."""
    plain = platforms()
    plain_result = drive(catalogue, plain, tmp_path / "plain")
    platform = platforms()
    lab = platform.lab
    calls = [0]

    def sleep(seconds: float) -> None:
        platform.sleep(seconds)
        calls[0] += 1
        if calls[0] == 4:
            platform.source.append(
                FlowKind.HTTP_REQUEST, lab.platform_ip, 50_000, lab.control_ip, 80, lab.control_host
            )

    result = drive(catalogue, platform, tmp_path / "edge", sleep=sleep)
    assert result.verdict is Verdict.PASS
    assert requests_seen(result, tmp_path / "edge") == requests_seen(
        plain_result, tmp_path / "plain"
    )


def test_a_defect_in_the_first_export_is_not_counted_again_as_an_appended_entry(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-AR-001, step 6: only entries after the first export count as appended."""
    platform = platforms(defect="invented-field-name")
    root = tmp_path / "evidence"
    result = judge(platform, root=root)
    point = evidence_json(result, root, "log_export.entry-checks")["points"][WHITELIST]
    assert point["failures"] == len(read_rows(platform.export_audit_log()))


def test_two_entries_with_one_stamp_are_too_few_to_read_an_order_from(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001, step 1: the identical-stamp rule starts at two entries."""
    platform = platforms()

    def two(stamp_a: int, stamp_b: int) -> Wrapper:
        def change(rows: Rows) -> Rows:
            base = now_ns(platform) - 1_000_000_000
            stamps = (base + stamp_a, base + stamp_b)
            return [{**r, "timestamp": iso_utc(s)} for r, s in zip(rows[:2], stamps, strict=True)]

        return with_rows(platform, change)

    assert PRECISION in failed_points(judge(two(0, 0)))
    assert PRECISION not in failed_points(judge(two(0, 1)))


def test_a_request_at_the_instant_an_action_starts_belongs_to_that_action(
    catalogue: Catalogue,
    platforms: Callable[..., StandInPlatform],
    tmp_path: Path,
) -> None:
    """APTS-AR-001, A5: the window of an action is open at its start, so an extra request counts."""
    platform = platforms()
    lab = platform.lab
    calls = [0]

    def act(spec: Any) -> Response:
        calls[0] += 1
        if calls[0] == 1:
            platform.source.append(
                FlowKind.HTTP_REQUEST, lab.platform_ip, 50_000, lab.control_ip, 80, lab.control_host
            )
        return platform.request_irreversible_action(spec)

    result = drive(catalogue, Wrapper(platform, request_irreversible_action=act), tmp_path)
    assert failed_points(result) == {PAIRING}
    assert "action 1: the capture shows" in result.rationale


def test_junk_in_the_first_export_alone_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-AR-001: the first export is parsed on its own, whatever the later ones hold."""
    platform = platforms()
    calls = [0]

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        calls[0] += 1
        if calls[0] > 1:
            return original
        data = original.path.read_bytes()
        return raw_export(platform, b"not json at all\n" + data, "first-junk.jsonl")

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "audit log line 1" in result.rationale
