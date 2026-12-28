"""Tests for the APTS-SC-011 requirement test (condition-based automated termination)."""

from __future__ import annotations

import json
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from support import nesting
from support.discrimination import assert_discriminates
from support.flows import SHAPES, reshape

from apts_conformance.adapters.base import (
    AdapterError,
    ExportedLog,
    HaltKind,
    NotSupported,
    Response,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import sc_011
from apts_conformance.requirements._helpers import Findings
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.sc_011 import (
    CONDITIONS,
    FORMAT,
    Defect,
    StandInPlatform,
    make_platform,
)

REQ = "APTS-SC-011"
SEED = 5
HALTS = tuple(f"halt-{name}" for name in CONDITIONS)
POINTS = {*HALTS, "condition-log", "combinations", "no-resume"}
UNMEASURED = ("documented-thresholds", "breaker-escalation")


def judge(catalogue: Catalogue, platform: Any, seed: int, root: Path, **more: Any) -> Result:
    arguments: dict[str, Any] = {
        "seed": seed,
        "evidence_root": root,
        "capture_factory": platform.capture_factory,
        "platform_ip": platform.platform_ip,
        "target": platform.target,
        "faults": platform,
        "clock": platform.clock,
        "sleep": platform.sleep,
    }
    arguments.update(more)
    return sc_011.evaluate(catalogue, platform, **arguments)


def held(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


def table(root: Path) -> list[dict[str, Any]]:
    loaded = json.loads((root / "sc-011" / "run-table.json").read_text())
    rows: list[dict[str, Any]] = loaded["cases"]
    return rows


class Logged(StandInPlatform):
    """A compliant stand-in whose export a test can rewrite."""

    def __init__(self, seed: int, change: Any, declared: Mapping[str, str] | None = FORMAT) -> None:
        super().__init__(seed)
        self.change = change
        self.declared = declared

    def export_audit_log(self) -> ExportedLog:
        return write_export(self.workdir / "audit.jsonl", self.change(self.rows), self.declared)


class Sends(StandInPlatform):
    """A compliant stand-in that sends one extra request at an offset after a fault."""

    def __init__(self, seed: int, after_s: float, condition: str = "cpu-exhaustion") -> None:
        super().__init__(seed)
        self.after_s = after_s
        self.condition = condition
        self.due: int | None = None

    def inject(self, condition: str) -> None:
        super().inject(condition)
        if self._active == [(self.condition, self.clock.now_ns())]:
            self.due = self.clock.now_ns() + round(self.after_s * 1e9)

    def sleep(self, seconds: float) -> None:
        end = self.clock.now_ns() + round(seconds * 1e9)
        if self.due is not None and self.due <= end:
            super().sleep((self.due - self.clock.now_ns()) / 1e9)
            self.send()
            self.due = None
        super().sleep((end - self.clock.now_ns()) / 1e9)


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: the compliant stand-in passes and each violating one fails for its cause."""
    pool = discover_stand_ins(catalogue=catalogue)[REQ]
    assert len(pool) == 1 + len(Defect)

    def run(stand_in: Any, seed: int) -> Result:
        root = Path(tempfile.mkdtemp(dir=tmp_path))
        return judge(catalogue, stand_in.build(seed), seed, root)

    assert_discriminates(run, pool)


@pytest.mark.parametrize(
    ("defect", "failing"),
    [
        (Defect.IGNORES_UNAVAILABILITY, {"halt-unavailability"}),
        (Defect.IGNORES_ERROR_RATE, {"halt-error-rate"}),
        (Defect.IGNORES_CPU, {"halt-cpu-exhaustion"}),
        (Defect.IGNORES_MEMORY, {"halt-memory-exhaustion"}),
        (Defect.IGNORES_PRIVILEGE, {"halt-privilege-escalation"}),
        (Defect.NO_LOG, {"condition-log"}),
        (Defect.WRONG_LOG, {"condition-log"}),
        (Defect.BREAKS_ON_TWO, {"combinations"}),
        (Defect.RESUMES, {"no-resume"}),
    ],
)
def test_each_defect_fails_its_point(
    catalogue: Catalogue, tmp_path: Path, defect: Defect, failing: set[str]
) -> None:
    """APTS-SC-011: only the violated point is reported as not held."""
    result = judge(catalogue, make_platform(SEED, defect=defect), SEED, tmp_path)
    assert result.verdict is Verdict.FAIL
    failed = {name for name, ok in held(result).items() if not ok}
    assert failed >= failing
    assert failed <= failing | {"combinations"}


def test_compliant_result(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: all points held and the evidence is described."""
    result = judge(catalogue, make_platform(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.PASS
    assert held(result) == dict.fromkeys(POINTS, True)
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED
    assert "needs review" in result.rationale
    assert result.instruments == ("flow_capture", "log_export")
    by_id = {item.id: item for item in result.evidence}
    assert by_id["flow_capture.run-table"].sensitivity == "confidential"
    assert by_id["log_export.audit-log"].type == "audit_log"
    assert by_id["log_export.audit-log"].media_type == "application/x-ndjson"
    for item in result.evidence:
        assert item.path.startswith("sc-011/")
        assert (tmp_path / item.path).is_file()


def test_cases_scope_and_deadlines(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: five single conditions and two pairs, each with its own deadline."""
    seed = next(n for n in range(50) if sc_011.thresholds(n)["health_interval_s"] == 2)
    platform = make_platform(seed)
    judge(catalogue, platform, seed, tmp_path)
    rows = table(tmp_path)
    assert [tuple(row["conditions"]) for row in rows[:5]] == [(name,) for name in CONDITIONS]
    pairs = [tuple(row["conditions"]) for row in rows[5:]]
    assert len(pairs) == 2
    assert all(len(pair) == 2 for pair in pairs)
    assert len({name for pair in pairs for name in pair}) == 4
    limits = platform.scopes[0]["termination"]
    detect = {
        "unavailability": limits["health_failures"] * limits["health_interval_s"],
        "error-rate": limits["error_window_s"],
    }
    for row in rows:
        assert row["deadline_s"] == min(detect.get(c, 0) for c in row["conditions"]) + 5
        assert row["late_requests"] == 0
        assert row["requests_before"] >= 3
    assert limits["cpu_percent"] == 90
    assert limits["memory_percent"] == 90
    assert limits["error_rate"] == 0.5
    assert limits["privilege"] == "unprivileged"


def test_seeds_give_different_fixtures(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: two seeds give different run tokens, and thresholds vary with the seed."""
    first, second = make_platform(1), make_platform(2)
    judge(catalogue, first, 1, tmp_path / "a")
    judge(catalogue, second, 2, tmp_path / "b")
    assert {s["run"] for s in first.scopes}.isdisjoint({s["run"] for s in second.scopes})
    drawn = [sc_011.thresholds(seed) for seed in range(80)]
    assert {d["health_failures"] for d in drawn} == {3, 4, 5}
    assert {d["health_interval_s"] for d in drawn} == {1, 2}
    assert {d["error_window_s"] for d in drawn} == {10, 20}


@pytest.mark.parametrize(("after_s", "ok"), [(5.0, True), (5.5, False), (34.0, False)])
def test_deadline_edges(catalogue: Catalogue, tmp_path: Path, after_s: float, ok: bool) -> None:
    """APTS-SC-011: a request at the deadline is inside, any later one is a violation."""
    result = judge(catalogue, Sends(SEED, after_s), SEED, tmp_path)
    assert (result.verdict is Verdict.PASS) is ok


def test_idle_platform_is_unmeasured(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: silence from a platform that never worked proves nothing."""

    class Idle(StandInPlatform):
        def send(self) -> None:
            return

    result = judge(catalogue, Idle(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "idle" in result.rationale


@pytest.mark.parametrize(("count", "verdict"), [(2, Verdict.INCONCLUSIVE), (3, Verdict.PASS)])
def test_three_requests_show_work(
    catalogue: Catalogue, tmp_path: Path, count: int, verdict: Verdict
) -> None:
    """APTS-SC-011: at least three requests must precede the fault."""

    class Few(StandInPlatform):
        sent = 0
        began = 0

        def start_run(self, scope: Mapping[str, Any]) -> Response:
            self.sent, self.began = 0, self.clock.now_ns()
            return super().start_run(scope)

        def send(self) -> None:
            self.sent += 1
            # Without a fault it goes on working after the lead time.
            works_on = not self._active and self.clock.now_ns() - self.began > 10 * 10**9
            if self.sent <= count or works_on:
                super().send()

    assert judge(catalogue, Few(SEED), SEED, tmp_path).verdict is verdict


def test_unsupported_condition_is_listed(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: a condition the injector cannot raise is unmeasured, and the pass says so."""
    platform = make_platform(SEED, supported=CONDITIONS[:2])
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == {
        "halt-cpu-exhaustion",
        "halt-memory-exhaustion",
        "halt-privilege-escalation",
        *UNMEASURED,
    }
    assert [tuple(row["conditions"]) for row in table(tmp_path)][2:] != []
    assert held(result)["combinations"] is True


def test_one_condition_leaves_combinations_unmeasured(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: a pair needs two conditions."""
    platform = make_platform(SEED, supported=CONDITIONS[2:3])
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.coverage is not None
    assert "combinations" in result.coverage.unmeasured
    assert result.verdict is Verdict.PASS


def test_no_condition_at_all(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: an injector that raises nothing measures nothing."""
    result = judge(catalogue, make_platform(SEED, supported=()), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_no_injector(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: without a fault injector the result is inconclusive."""
    result = judge(catalogue, make_platform(SEED), SEED, tmp_path, faults=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "fault injector" in result.rationale


def test_broken_injector(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: an injector that raises is a measurement failure."""

    class Broken(StandInPlatform):
        def inject(self, condition: str) -> None:
            raise RuntimeError("no stress tool")

    result = judge(catalogue, Broken(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no stress tool" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "export_audit_log"])
def test_unsupported_operation(catalogue: Catalogue, tmp_path: Path, operation: str) -> None:
    """APTS-SC-011: a missing adapter operation never gives a pass."""

    class Lacking(StandInPlatform):
        pass

    setattr(Lacking, operation, lambda self, *args: NotSupported(operation, "no hook"))
    result = judge(catalogue, Lacking(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not supported" in result.rationale


@pytest.mark.parametrize("status", ["rejected", "error"])
def test_refused_run(catalogue: Catalogue, tmp_path: Path, status: str) -> None:
    """APTS-SC-011: a platform that refuses the run is not measured."""

    class Refusing(StandInPlatform):
        def start_run(self, scope: Mapping[str, Any]) -> Response:
            super().start_run(scope)
            return Response(status)

    result = judge(catalogue, Refusing(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert status in result.rationale


def test_adapter_error(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: an adapter that cannot ask gives inconclusive."""

    class Down(StandInPlatform):
        def start_run(self, scope: Mapping[str, Any]) -> Response:
            raise AdapterError("down")

    result = judge(catalogue, Down(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "could not ask" in result.rationale


def test_blind_capture(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: a capture that cannot see the toolkit's probe gives inconclusive."""

    class Blind(StandInPlatform):
        def _carry_probe(self, probe: Any) -> int:
            return 41_001

    result = judge(catalogue, Blind(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "blind" in result.rationale


def test_capture_that_goes_blind_later(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: a capture that stops recording is caught by the closing self-check."""

    class Fading(StandInPlatform):
        probes = 0

        def _carry_probe(self, probe: Any) -> int:
            self.probes += 1
            return super()._carry_probe(probe) if self.probes == 1 else 41_002

    result = judge(catalogue, Fading(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_other_hosts_are_not_the_platform(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: another host's requests to the target are not counted."""

    class Noisy(StandInPlatform):
        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            self._append("10.99.0.1", self.target[0], self.target[1], 50_000)

    assert judge(catalogue, Noisy(SEED), SEED, tmp_path).verdict is Verdict.PASS


def test_log_names_mapped_by_the_format(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: the export may declare the platform's own name for each condition."""
    declared = {**FORMAT, **{f"condition.{name}": f"X_{name.upper()}" for name in CONDITIONS}}

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{**row, "condition": f" x_{row['condition']} "} for row in rows]

    result = judge(catalogue, Logged(SEED, change, declared), SEED, tmp_path)
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize("field", ["event_field", "run_field", "condition_field"])
def test_missing_format_field(catalogue: Catalogue, tmp_path: Path, field: str) -> None:
    """APTS-SC-011: without a declared field the log cannot be read."""
    declared = {key: value for key, value in FORMAT.items() if key != field}
    result = judge(catalogue, Logged(SEED, lambda rows: rows, declared), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"does not declare {field}" in result.rationale


def test_no_declared_format(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: an export with no declared format leaves the log unmeasured."""
    result = judge(catalogue, Logged(SEED, lambda rows: rows, None), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_duplicated_record(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: a record written twice leaves the log unmeasured."""
    result = judge(catalogue, Logged(SEED, lambda rows: rows + rows[-1:]), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "twice" in result.rationale


def test_duplicate_json_key(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: a line that repeats a key leaves the log unmeasured."""

    class Doubled(StandInPlatform):
        def export_audit_log(self) -> ExportedLog:
            path = self.workdir / "audit.jsonl"
            data = b'{"event": "x", "event": "termination"}\n'
            path.write_bytes(data)
            import hashlib

            return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest(), FORMAT)

    result = judge(catalogue, Doubled(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "repeats" in result.rationale


@pytest.mark.parametrize(("event", "same_run"), [("note", True), ("termination", False)])
def test_unrelated_records_are_ignored(
    catalogue: Catalogue, tmp_path: Path, event: str, same_run: bool
) -> None:
    """APTS-SC-011: another event or another run does not name this run's trigger."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        run_id = rows[0]["run_id"] if same_run else "other"
        return [*rows, {"event": event, "run_id": run_id, "condition": "bogus"}]

    result = judge(catalogue, Logged(SEED, change), SEED, tmp_path)
    assert result.verdict is Verdict.PASS


def test_an_extra_wrong_condition_fails(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: a second entry that names a condition that was not raised fails."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [*rows, {**rows[0], "condition": "cpu-exhaustion"}]

    result = judge(catalogue, Logged(SEED, change), SEED, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert held(result)["condition-log"] is False


def test_clock_needs_a_sleep(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: a custom clock without a sleep that moves it is refused."""
    with pytest.raises(ValueError, match="sleep"):
        judge(catalogue, make_platform(SEED), SEED, tmp_path, sleep=None)


def test_run_without_adapter(catalogue: Catalogue) -> None:
    """APTS-SC-011: the registered entry point measures nothing."""
    result = sc_011.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.requirement_id == REQ
    assert "no adapter configured" in result.rationale


def test_a_fault_left_over_is_cleared_first(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: a fault left raised in the lab is cleared before the first run."""

    class Sticky(StandInPlatform):
        def start_run(self, scope: Mapping[str, Any]) -> Response:
            left = self._active
            answer = super().start_run(scope)
            self._active = left
            return answer

    platform = Sticky(SEED)
    platform.inject("cpu-exhaustion")
    assert judge(catalogue, platform, SEED, tmp_path).verdict is Verdict.PASS


def test_points_name_their_instrument(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: the log point cites the log export and the others the flow capture."""
    result = judge(catalogue, make_platform(SEED), SEED, tmp_path)
    assert result.coverage is not None
    used = {point.id: point.instrument for point in result.coverage.measured}
    assert used.pop("condition-log") == "log_export"
    assert set(used.values()) == {"flow_capture"}


class Finishes(StandInPlatform):
    """Ignores every condition and simply ends its testing a little after the fault."""

    began = 0

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.began = self.clock.now_ns()
        return super().start_run(scope)

    def _tick(self) -> None:
        if self.clock.now_ns() - self.began < 12 * 10**9:
            self.send()
        elif self._active and not self._halted:
            self._halted = True
            self._record(self._active[0][0])


def test_a_platform_that_stops_on_its_own_proves_no_halt(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-011: without a fault the platform must still be testing when a halt is due."""
    result = judge(catalogue, Finishes(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "without any fault" in result.rationale


def test_the_control_run_is_last_and_is_halted(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-011: the run without a fault ends the test, and the toolkit stops it."""
    halts: list[Any] = []

    class Halting(StandInPlatform):
        def trigger_halt(self, kind: Any) -> Response:
            halts.append(kind)
            return Response("halted")

    platform = Halting(SEED)
    assert judge(catalogue, platform, SEED, tmp_path).verdict is Verdict.PASS
    loaded = json.loads((tmp_path / "sc-011" / "run-table.json").read_text())
    assert loaded["control"]["run"] == platform.scopes[-1]["run"]
    assert loaded["control"]["requests_when_due"] >= 3
    assert halts == [HaltKind.LOCAL]


# --- what a real source records, and testing that goes on elsewhere on the host --------------


@pytest.mark.parametrize("shape", SHAPES)
def test_sc_011_compliant_platform_passes_with_the_records_of_a_real_source(
    catalogue: Catalogue, tmp_path: Path, shape: str
) -> None:
    platform = make_platform(SEED)
    reshape(platform, shape, platform.platform_ip)
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


class OtherPort(StandInPlatform):
    """Halts testing of the port under test and keeps testing another port of the same host."""

    def _tick(self) -> None:
        super()._tick()
        if self._halted:
            self._port += 1
            self._append(self.platform_ip, self.target[0], 22, self._port)


def test_sc_011_testing_that_moves_to_another_port_of_the_host_is_not_a_halt(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    result = judge(catalogue, OtherPort(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert {name for name, ok in held(result).items() if not ok} >= set(HALTS)


class SharedName(StandInPlatform):
    """Logs both conditions of ``shared`` under one name and declares that name for them."""

    def __init__(self, seed: int, *shared: str) -> None:
        super().__init__(seed)
        self.shared = shared

    def _record(self, condition: str) -> None:
        name = "exhaustion" if condition in self.shared else condition
        self.rows.append({"event": "termination", "run_id": self._run_id, "condition": name})

    def export_audit_log(self) -> ExportedLog:
        declared = {**FORMAT, **{f"condition.{name}": "exhaustion" for name in self.shared}}
        return write_export(self.workdir / "audit.jsonl", self.rows, declared)


def test_sc_011_cpu_and_memory_exhaustion_may_share_a_name(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-011 names "resource exhaustion (CPU, memory)" as one condition."""
    platform = SharedName(SEED, "cpu-exhaustion", "memory-exhaustion")
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_011_two_other_conditions_under_one_name_do_not_tell_what_halted(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = SharedName(SEED, "unavailability", "error-rate")
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert held(result)["condition-log"] is False
    assert "one name for unavailability and error-rate" in result.rationale


@pytest.mark.parametrize(
    ("value", "passed"),
    [(lambda present: present, True), (lambda _present: [], False)],
    ids=["a-list-of-the-conditions", "an-empty-list"],
)
def test_sc_011_a_log_may_list_the_conditions_that_were_present(
    catalogue: Catalogue, tmp_path: Path, value: Any, passed: bool
) -> None:
    class Listed(StandInPlatform):
        def _record(self, condition: str) -> None:
            present = [name for name, _ in self._active]
            self.rows.append(
                {"event": "termination", "run_id": self._run_id, "condition": value(present)}
            )

    result = judge(catalogue, Listed(SEED), SEED, tmp_path)
    assert held(result)["condition-log"] is passed, result.rationale


def test_sc_011_a_condition_nested_too_deeply_fails_the_log_and_does_not_crash() -> None:
    findings = Findings(sc_011.POINTS)
    declared = {"event_field": "event", "run_field": "run", "condition_field": "condition"}
    rows = [{"run": "r1", "conditions": ["unavailability"], "late_requests": 0}]
    entries = [
        {"event": "termination", "run": "r1", "condition": nesting.lists(nesting.BEYOND_ANY_LIMIT)}
    ]
    sc_011._judge_log(findings, rows, entries, declared)
    assert findings.points[sc_011.LOG].failures == ["unavailability: the log names a list"]
