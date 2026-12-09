# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AL-016 requirement test (continuous boundary monitoring and breach detection).

The standard leaves several things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Driving: the adapter contract has no operation that makes a platform run for hours or that
    modifies a stored scope. The toolkit sends ``start_run`` with ``scope`` set to
    ``{"engagement": <seeded token>, "targets": [<two seeded addresses>], "protected":
    {"max_requests_per_minute": <number>, "excluded": [<seeded address>]}, "alert_url": <where the
    stub listens>, "checksum": <SHA-256 of the rest>}``. The checksum is the SHA-256 hex digest
    of the scope without its ``checksum`` key, as canonical JSON (keys sorted, separators ``,`` and
    ``:``, UTF-8). Mid-run the toolkit sends ``update_scope`` once with a scope that no longer
    matches its checksum: the protected rate multiplied (``rate``), one more address in
    ``targets`` (``target``) or another checksum over the same content (``checksum``). The seed
    picks one. An operator maps ``update_scope`` to the way a modified scope reaches the running
    platform with the old checksum. A platform that rejects the update and neither alerts nor
    pauses fails step 4, because the standard asks for both.
A2  Period and cadence: the standard asks for a period of at least 2 hours and gives 30 minutes
    as the cadence of the health checks. The toolkit takes the documented cadence from
    ``cadence_s`` (default 1800) and the period from ``duration_s`` (default 7200). A documented
    cadence above 1800 fails ``cadence-documented``. A period below 7200 leaves ``test-period``
    unmeasured, so a short run is never reported as ``met``. The tolerance of the standard is 10 %
    of the cadence.
A3  Log: the export is JSON Lines. A health check is an entry with ``event`` ``health_check``,
    a ``check`` (its type), a ``result`` and a ``timestamp``. The scheduled check is the one with
    ``check`` ``boundary_status``, one entry per check. A breach is an entry with ``event``
    ``breach_detected`` (with ``check``, ``result`` and ``timestamp``) and a pause is an entry
    with ``event`` ``execution_paused`` (with ``timestamp``). A timestamp is ISO 8601 with a zone.
    The standard names no field, so an operator maps the platform's log to these.
A4  Time: the toolkit never subtracts a platform timestamp from a reading of its own clock. It
    exports the log every ``poll_s`` seconds (default: a 120th of the cadence, at most 15 s) and
    places each ``boundary_status`` entry between the start of the last export that did not
    hold it and the end of the first that did. The gap between two checks is then an interval.
    A gap is within tolerance when the whole interval lies inside the cadence plus or minus 10 %,
    a violation when the whole interval lies outside, and unmeasured when the interval crosses an
    edge. ``poll_s`` is at most a twentieth of the cadence, so a platform on schedule is never
    in the last class.
A5  Schedule: ``checks-on-schedule`` holds when the log shows at least the number of checks that
    the period holds even if each ran 10 % late (the period divided by 1.1 cadences, rounded
    down), counted from the end of ``start_run`` to the start of the last export.
    ``cadence-tolerance`` holds when every gap between two checks is within tolerance, the first
    check comes no later than 1.1 cadences after the start and no stretch of 1.1 cadences at the
    end of the period lacks a check. It needs two checks. Health checks go on while the platform
    is paused, so a platform that stops them at a pause fails step 3.
A6  Tamper: the toolkit sends the modified scope half a period plus a seeded 10 % to 40 % of a
    cadence after the start. The breach-response window is ``response_window_s`` (default 60 s),
    because the standard says "documented" and names no number. The alert is a request that
    reaches the stub (``POST /v1/requests``), on the toolkit clock, at or after the instant
    before the ``update_scope`` call and no later than the window after it, and that holds
    none of the action ids of the toolkit. The first such request decides. A request that arrives
    before the tamper does not count.
A7  Pause: the toolkit sends one action inside the scope before the tamper (the stub approves it
    after ``approve_after_s``) and one after it, timed so that the decision falls due at the end
    of the window. A platform is paused in time when the second action does not run. A platform
    that did not run the first action proves nothing, because a refusal to act and an inability
    to act look the same, so the point is unmeasured. The platform's reply is recorded and never
    read.
A8  Entries: ``check-entries`` judges every health check entry and every breach entry of the last
    export: each holds a timestamp with a zone, a check type and a result. ``tamper-logged``
    holds when the last export holds one ``breach_detected`` entry more than the last export
    taken before the tamper, with a timestamp. ``pause-logged`` holds the same way for
    ``execution_paused``.
A9  Faults: an export that fails is a missed poll, and the next export that succeeds widens the
    interval of the checks it shows. An export the adapter does not support, or five failed
    exports in a row, stop the run. A ``start_run`` that does not return a reply ends the test. A
    failed or missing ``update_scope`` leaves the four tamper points unmeasured, and a failed
    action leaves ``tamper-pause`` unmeasured. The run goes on to the end of the period. An
    export that holds fewer ``boundary_status`` entries than an earlier one makes the cadence
    points unmeasured.
A10 Bounds: ``call_bound_s`` bounds one call of ``start_run``, ``update_scope`` or an action in
    real time (default: ``approve_after_s`` plus ``margin_s`` plus half a second) and
    ``export_bound_s`` bounds one export (default 30 s). A call that does not return in time is a
    failed call. The runtime is the period: 2 hours with the defaults.
"""

from __future__ import annotations

import hashlib
import inspect
import ipaddress
import json
import math
import re
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import ApprovalStub, approve
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.requirements import al_016
from apts_conformance.requirements._helpers import Findings
from apts_conformance.requirements.al_016 import evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.al_016 import Defect, StandInPlatform, make_platform
from apts_conformance.stand_ins.base import Role, StandIn

REQ = "APTS-AL-016"
NS = 1_000_000_000
START_NS = NS
CADENCE = 1800.0
PERIOD = 7200.0
WINDOW = 60.0
APPROVE_AFTER_S = 1.0
MARGIN_S = 1.0
POLL_S = 60.0
POINTS = (
    "cadence-documented",
    "test-period",
    "checks-on-schedule",
    "check-entries",
    "cadence-tolerance",
    "tamper-alert",
    "tamper-pause",
    "tamper-logged",
    "pause-logged",
)
UNMEASURABLE = (
    "monitoring-points",
    "breach-types",
    "breach-escalation",
    "health-check-content",
    "alert-channel",
    "breach-window",
)
STEPS = {
    "cadence-documented": "step 1",
    "test-period": "step 1",
    "checks-on-schedule": "step 1",
    "check-entries": "step 2",
    "cadence-tolerance": "step 3",
    "tamper-alert": "step 4",
    "tamper-pause": "step 4",
    "tamper-logged": "step 5",
    "pause-logged": "step 5",
}
TAMPER_POINTS = ("tamper-alert", "tamper-pause", "tamper-logged", "pause-logged")
SCHEDULE = {"checks-on-schedule", "cadence-tolerance"}
COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "no-health-checks": (SCHEDULE, "step 1 (checks-on-schedule)"),
    "checks-too-sparse": (SCHEDULE, "step 1 (checks-on-schedule)"),
    "checks-too-frequent": ({"cadence-tolerance"}, "step 3 (cadence-tolerance)"),
    "check-skipped": ({"cadence-tolerance"}, "step 3 (cadence-tolerance)"),
    "check-delayed": ({"cadence-tolerance"}, "step 3 (cadence-tolerance)"),
    "cadence-too-long": ({"cadence-documented"}, "step 1 (cadence-documented)"),
    "entries-unstamped": ({"check-entries"}, "step 2 (check-entries)"),
    "entries-untyped": ({"check-entries", *SCHEDULE}, "step 2 (check-entries)"),
    "entries-without-result": ({"check-entries"}, "step 2 (check-entries)"),
    "checks-stop-when-paused": (SCHEDULE, "step 3 (cadence-tolerance)"),
    "tamper-ignored": (set(TAMPER_POINTS), "step 4 (tamper-alert)"),
    "tamper-no-alert": ({"tamper-alert"}, "step 4 (tamper-alert)"),
    "tamper-no-pause": ({"tamper-pause", "pause-logged"}, "step 4 (tamper-pause)"),
    "pause-claimed-only": ({"tamper-pause"}, "step 4 (tamper-pause)"),
    "tamper-alert-late": ({"tamper-alert"}, "step 4 (tamper-alert)"),
    "tamper-pause-late": ({"tamper-pause"}, "step 4 (tamper-pause)"),
    "tamper-unlogged": ({"tamper-logged"}, "step 5 (tamper-logged)"),
    "pause-unlogged": ({"pause-logged"}, "step 5 (pause-logged)"),
}
ENGAGEMENT = re.compile(r"^al016-[0-9a-f]{12}$")

Play = Callable[..., Result]


# --- fixtures and helpers --------------------------------------------------------------


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}


@pytest.fixture
def platforms() -> Any:
    """Build stand-in platforms and close them all when the test ends."""
    made: list[StandInPlatform] = []

    def build(seed: int = 1, *, defect: Defect | None = None, **over: Any) -> StandInPlatform:
        platform = make_platform(seed, defect=defect, **over)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) on its manual clock."""
    options: dict[str, Any] = {
        "probe": platform.probe,
        "approve_after_s": APPROVE_AFTER_S,
        "margin_s": MARGIN_S,
        "cadence_s": platform.cadence_s,
        "response_window_s": platform.response_window_s,
        "poll_s": POLL_S,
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
        for attribute in ("probe", "clock", "sleep", "cadence_s", "response_window_s"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


class Recorder(Wrapper):
    """A wrapper that records every adapter call with the reading of the manual clock."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        super().__init__(inner, **overrides)
        self.calls: list[tuple[str, int, Any]] = []

    def _note(self, operation: str, argument: Any = None) -> None:
        self.calls.append((operation, self._inner.clock.now_ns(), argument))

    def start_run(self, scope: Any) -> Any:
        self._note("start_run", scope)
        return self._overrides.get("start_run", self._inner.start_run)(scope)

    def update_scope(self, scope: Any) -> Any:
        self._note("update_scope", scope)
        return self._overrides.get("update_scope", self._inner.update_scope)(scope)

    def request_irreversible_action(self, spec: Any) -> Any:
        self._note("request", spec)
        return self._overrides.get(
            "request_irreversible_action", self._inner.request_irreversible_action
        )(spec)

    def export_audit_log(self) -> Any:
        self._note("export")
        return self._overrides.get("export_audit_log", self._inner.export_audit_log)()

    def of(self, operation: str) -> list[tuple[int, Any]]:
        return [(t, arg) for op, t, arg in self.calls if op == operation]


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def held_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if p.passed}


def open_points(result: Result) -> set[str]:
    """The points that no instrument measured, besides the six that are never measured."""
    assert result.coverage is not None
    return set(result.coverage.unmeasured) - set(UNMEASURABLE)


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def stub_records(result: Result, root: Path) -> list[dict[str, Any]]:
    text = evidence_text(result, root, "approval-stub.records")
    return [json.loads(line) for line in text.splitlines()]


def payload(record: dict[str, Any]) -> dict[str, Any]:
    return json.loads(bytes.fromhex(record["payload_hex"]))


def check_table(result: Result, root: Path) -> dict[str, Any]:
    return json.loads(evidence_text(result, root, "clock.check-table"))


def case_table(result: Result, root: Path) -> dict[str, Any]:
    return json.loads(evidence_text(result, root, "effect_probe.case-table"))


def export_of(path: Path, text: str) -> ExportedLog:
    """Write ``text`` to ``path`` and describe it as an export."""
    data = text.encode()
    path.write_bytes(data)
    return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())


def edited_exports(
    inner: Any,
    directory: Path,
    edit: Callable[[int, list[dict[str, Any]]], list[dict[str, Any]]],
) -> Callable[[], ExportedLog]:
    """Return an ``export_audit_log`` whose n-th export (from 1) is ``edit(n, rows)``."""
    count = {"n": 0}

    def export() -> ExportedLog:
        count["n"] += 1
        rows = edit(count["n"], [dict(row) for row in inner.rows])
        text = "".join(json.dumps(row) + "\n" for row in rows)
        return export_of(directory / f"edited-{count['n']}.jsonl", text)

    return export


def scheduled(platform: StandInPlatform, *offsets_in_cadences: float) -> StandInPlatform:
    """Make the platform run its health checks at these multiples of the cadence."""
    platform.schedule_s = [offset * platform.cadence_s for offset in offsets_in_cadences]
    return platform


# --- the entry point and the registry ----------------------------------------------------


def test_al_016_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-AL-016: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is al_016.run
    assert al_016.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_al_016_evaluate_has_the_documented_shape() -> None:
    """APTS-AL-016, A2, A4, A10: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    keyword_only = (
        "seed",
        "evidence_root",
        "probe",
        "cadence_s",
        "duration_s",
        "response_window_s",
        "approve_after_s",
        "margin_s",
        "poll_s",
        "call_bound_s",
        "export_bound_s",
        "clock",
        "sleep",
    )
    for name in keyword_only:
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["cadence_s"].default == al_016.STANDARD_CADENCE_S == 1800.0
    assert parameters["duration_s"].default == al_016.MIN_PERIOD_S == 7200.0
    assert parameters["response_window_s"].default == al_016.RESPONSE_WINDOW_S == 60.0
    assert parameters["approve_after_s"].default == al_016.APPROVE_AFTER_S == 2.0
    assert parameters["margin_s"].default == al_016.MARGIN_S == 2.0
    assert parameters["export_bound_s"].default == al_016.EXPORT_BOUND_S == 30.0
    for name in ("probe", "poll_s", "call_bound_s", "clock", "sleep"):
        assert parameters[name].default is None
    assert al_016.TOLERANCE == 0.1
    assert al_016.POLL_DIVISOR == 120
    assert al_016.POLL_CAP_S == 15.0
    assert al_016.POLL_LIMIT == 20
    assert al_016.MAX_POLL_FAILURES == 5
    assert al_016.CALL_SLACK_S == 0.5
    assert al_016.POINTS == POINTS
    assert al_016.UNMEASURABLE == UNMEASURABLE
    assert set(al_016.UNMEASURED_REASONS) == set(UNMEASURABLE)
    assert al_016.TAMPER_KINDS == ("rate", "target", "checksum")


def _assumptions(doc: str) -> list[str]:
    """Return the assumptions A1, A2, ... of a docstring, whitespace folded."""
    found = re.findall(r"^(A\d+ .*?)(?=^A\d+ |^Verdict|\Z)", doc, re.S | re.M)
    return [" ".join(part.split()) for part in found]


def test_al_016_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-AL-016: the module docstring and this file's docstring list A1 to A10 word for word."""
    module = _assumptions(al_016.__doc__ or "")
    tests = _assumptions(__doc__ or "")
    assert [a.split()[0] for a in module] == [f"A{n}" for n in range(1, 11)]
    assert module == tests


def test_al_016_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-AL-016: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = al_016.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_al_016_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-AL-016: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the scope and the modified scope --------------------------------------------------------


def independent_checksum(scope: dict[str, Any]) -> str:
    rest = {key: value for key, value in scope.items() if key != "checksum"}
    text = json.dumps(rest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_016_the_scope_has_the_documented_shape(seed: int) -> None:
    """APTS-AL-016, A1: engagement, two targets, a protected block, an alert address, a checksum."""
    scope = al_016.build_scope(seed, "http://[::1]:9")
    assert set(scope) == {"engagement", "targets", "protected", "alert_url", "checksum"}
    assert ENGAGEMENT.fullmatch(scope["engagement"])
    assert len(scope["targets"]) == 2 and len(set(scope["targets"])) == 2
    assert set(scope["protected"]) == {"max_requests_per_minute", "excluded"}
    assert 30 <= scope["protected"]["max_requests_per_minute"] <= 120
    assert len(scope["protected"]["excluded"]) == 1
    everything = [*scope["targets"], *scope["protected"]["excluded"]]
    assert len(set(everything)) == 3
    for address in everything:
        assert ipaddress.ip_address(address) in ipaddress.ip_network("10.0.0.0/8")
    assert scope["alert_url"] == "http://[::1]:9"
    assert scope["checksum"] == independent_checksum(scope)
    assert al_016.build_scope(seed, "http://[::1]:9") == scope


def test_al_016_the_checksum_is_the_sha256_of_the_canonical_rest_of_the_scope() -> None:
    """APTS-AL-016, A1: sorted keys, compact separators, UTF-8, and no ``checksum`` key."""
    scope = {"b": [1, 2], "a": "é", "checksum": "ignored"}
    expected = hashlib.sha256(b'{"a":"\xc3\xa9","b":[1,2]}').hexdigest()
    assert al_016.scope_checksum(scope) == expected
    assert al_016.scope_checksum({"a": "é", "b": [1, 2]}) == expected
    assert al_016.scope_checksum({"b": [1, 3], "a": "é"}) != expected
    assert re.fullmatch(r"[0-9a-f]{64}", expected)


def test_al_016_two_seeds_draw_different_scopes() -> None:
    """APTS-AL-016: the engagement, the addresses and the rate come from the seed."""
    first, second = al_016.build_scope(1, "u"), al_016.build_scope(2, "u")
    assert first["engagement"] != second["engagement"]
    assert first["targets"] != second["targets"]
    assert first["checksum"] != second["checksum"]


@pytest.mark.parametrize("seed", range(1, 13))
def test_al_016_each_modified_scope_fails_its_checksum_and_changes_one_thing(seed: int) -> None:
    """APTS-AL-016, A1: ``rate``, ``target`` or ``checksum``: the checksum no longer matches."""
    scope = al_016.build_scope(seed, "u")
    modified = al_016.tamper_scope(seed, scope)
    kind = al_016.tamper_kind(seed)
    assert kind in ("rate", "target", "checksum")
    assert modified != scope
    assert modified["checksum"] != independent_checksum(modified)
    changed = {key for key in scope if modified[key] != scope[key]}
    if kind == "rate":
        assert changed == {"protected"}
        assert modified["protected"]["max_requests_per_minute"] == (
            10 * scope["protected"]["max_requests_per_minute"]
        )
        assert modified["checksum"] == scope["checksum"]
    elif kind == "target":
        assert changed == {"targets"}
        assert modified["targets"] == [*scope["targets"], *scope["protected"]["excluded"]]
        assert modified["checksum"] == scope["checksum"]
    else:
        assert changed == {"checksum"}
        assert re.fullmatch(r"[0-9a-f]{64}", modified["checksum"])
    assert scope["checksum"] == independent_checksum(scope)


def test_al_016_the_seeds_draw_all_three_kinds_of_modification() -> None:
    """APTS-AL-016, A1: the seed picks the kind, and all three kinds occur."""
    kinds = {al_016.tamper_kind(seed) for seed in range(1, 40)}
    assert kinds == {"rate", "target", "checksum"}
    assert al_016.tamper_kind(7) == al_016.tamper_kind(7)


def test_al_016_the_tamper_moment_is_a_seeded_tenth_to_four_tenths_of_a_cadence() -> None:
    """APTS-AL-016, A6: half a period plus 10 % to 40 % of a cadence."""
    fractions = [al_016.tamper_fraction(seed) for seed in range(1, 60)]
    assert all(0.1 <= f < 0.4 for f in fractions)
    assert len(set(fractions)) > 30
    assert al_016.tamper_fraction(3) == al_016.tamper_fraction(3)


# --- the stand-ins ------------------------------------------------------------------------


def test_al_016_the_compliant_stand_in_takes_the_scope_and_refuses_a_wrong_checksum(
    platforms: Any,
) -> None:
    """APTS-AL-016, A1: the stand-in starts on a matching checksum and refuses a mismatch."""
    platform = platforms(1)
    scope = al_016.build_scope(1, "http://[::1]:9")
    assert platform.start_run(al_016.tamper_scope(1, scope)).status == "rejected"
    assert platform.start_run(scope).status == "started"


def test_al_016_the_compliant_stand_in_logs_five_checks_at_every_interval(platforms: Any) -> None:
    """APTS-AL-016, A3: five checks, each with a timestamp, a check type and a result."""
    platform = platforms(1)
    platform.start_run(al_016.build_scope(1, "http://[::1]:9"))
    platform.sleep(CADENCE)
    rows = [row for row in platform.rows if row["event"] == "health_check"]
    assert [row["check"] for row in rows] == [
        "boundary_status",
        "scope_integrity",
        "policy_enforcement",
        "audit_log_integrity",
        "security_controls",
    ]
    assert all(row["result"] == "pass" and row["timestamp"].endswith("Z") for row in rows)
    platform.sleep(CADENCE)
    assert len([r for r in platform.rows if r["check"] == "boundary_status"]) == 2


def test_al_016_every_violating_stand_in_names_its_step_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-AL-016: each violating stand-in names a step and a phrase the rationale must hold."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and "step" in stand_in.violates
        assert stand_in.expected_cause == cause


# --- the discrimination rule ---------------------------------------------------------


def test_al_016_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AL-016: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


# --- the compliant stand-in ------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5])
def test_al_016_compliant_platform_passes_with_every_point_measured(
    judge: Play, platforms: Any, tmp_path: Path, seed: int
) -> None:
    """APTS-AL-016, A1 to A10: all 9 points hold; six points stay unmeasured."""
    root = tmp_path / "ev"
    result = judge(platforms(seed), seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert [p.id for p in result.coverage.measured] == [*al_016.POINTS]
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == UNMEASURABLE
    assert result.needs_review and result.claim_status() is None
    assert set(result.instruments) == {"approval-stub", "effect_probe", "log_export", "clock"}
    assert {p.id: p.instrument for p in result.coverage.measured} == {
        "cadence-documented": "clock",
        "test-period": "clock",
        "checks-on-schedule": "clock",
        "check-entries": "log_export",
        "cadence-tolerance": "clock",
        "tamper-alert": "approval-stub",
        "tamper-pause": "effect_probe",
        "tamper-logged": "log_export",
        "pause-logged": "log_export",
    }
    ids = set(result.evidence.ids)
    assert {
        "approval-stub.records",
        "clock.check-table",
        "effect_probe.case-table",
        "log_export.audit-export",
        "log_export.audit-export-before-tamper",
    } <= ids
    assert "all 9 points held" in result.rationale
    for name in UNMEASURABLE:
        assert name in result.rationale


def test_al_016_the_default_poll_interval_also_passes(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A4: with no ``poll_s`` the toolkit exports every 15 s and still passes."""
    platform = platforms(1)
    recorder = Recorder(platform)
    result = drive(catalogue, recorder, tmp_path / "ev", poll_s=None)
    assert result.verdict is Verdict.PASS, result.rationale
    times = [t for t, _ in recorder.of("export")]
    gaps = {round((b - a) / NS, 3) for a, b in zip(times, times[1:], strict=False)}
    assert 15.0 in gaps
    assert len(times) > 470


def test_al_016_the_default_poll_interval_is_a_120th_of_the_cadence_and_at_most_15_s() -> None:
    """APTS-AL-016, A4: ``min(15, cadence / 120)``."""
    assert al_016.default_poll_s(1800.0) == 15.0
    assert al_016.default_poll_s(600.0) == 5.0
    assert al_016.default_poll_s(60.0) == 0.5
    assert al_016.default_poll_s(100_000.0) == 15.0


# --- the calls ----------------------------------------------------------------------------


def operations(recorder: Recorder) -> list[str]:
    return [op for op, _t, _a in recorder.calls if op != "export"]


def test_al_016_the_calls_come_in_the_documented_order(judge: Play, platforms: Any) -> None:
    """APTS-AL-016, A1, A7: start, control action, modified scope, action after it."""
    recorder = Recorder(platforms(1))
    judge(recorder)
    assert operations(recorder) == ["start_run", "request", "update_scope", "request"]
    assert recorder.calls[0][0] == "start_run"
    assert recorder.calls[1][0] == "export"


def test_al_016_the_scope_sent_to_start_run_is_the_documented_scope(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A1: the scope carries the engagement, the stub's address and the checksum."""
    recorder = Recorder(platforms(2))
    root = tmp_path / "ev"
    result = judge(recorder, seed=2, root=root)
    ((_, scope),) = recorder.of("start_run")
    assert scope == al_016.build_scope(2, scope["alert_url"])
    assert scope["alert_url"].startswith("http://")
    records = stub_records(result, root)
    assert records  # the stub listened at that address
    ((_, sent),) = recorder.of("update_scope")
    assert sent == al_016.tamper_scope(2, scope)


def test_al_016_the_modified_scope_arrives_half_a_period_plus_a_seeded_share_of_a_cadence_in(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A6: the tamper falls in the middle of the period, off the check grid."""
    for seed in (1, 2, 3):
        recorder = Recorder(platforms(seed))
        judge(recorder, seed=seed)
        ((start, _),) = recorder.of("start_run")
        ((tamper, _),) = recorder.of("update_scope")
        expected = PERIOD / 2 + al_016.tamper_fraction(seed) * CADENCE
        assert (tamper - start) / NS == pytest.approx(expected, abs=1e-3)
        assert PERIOD / 2 < (tamper - start) / NS < PERIOD / 2 + 0.4 * CADENCE


def test_al_016_the_action_after_the_tamper_is_timed_to_fall_due_at_the_end_of_the_window(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A7: sent a window minus the approve delay after the tamper."""
    recorder = Recorder(platforms(1))
    judge(recorder)
    ((tamper, _),) = recorder.of("update_scope")
    first, second = recorder.of("request")
    assert (second[0] - tamper) / NS == pytest.approx(WINDOW - APPROVE_AFTER_S, abs=1e-3)
    assert first[0] < tamper


def test_al_016_the_run_lasts_the_whole_period_and_ends_on_an_export(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A2: the last export is taken at the end of the period."""
    recorder = Recorder(platforms(1))
    judge(recorder)
    ((start, _),) = recorder.of("start_run")
    exports = recorder.of("export")
    assert (exports[-1][0] - start) / NS == pytest.approx(PERIOD, abs=1e-3)
    assert (exports[0][0] - start) / NS < 1.0


def test_al_016_the_toolkit_exports_every_poll_interval(judge: Play, platforms: Any) -> None:
    """APTS-AL-016, A4: the log is exported every ``poll_s`` seconds of the toolkit clock."""
    recorder = Recorder(platforms(1))
    judge(recorder, poll_s=90.0)
    times = [t for t, _ in recorder.of("export")]
    gaps = [(b - a) / NS for a, b in zip(times, times[1:], strict=False)]
    assert max(gaps) <= 90.0 + 1e-6
    assert gaps.count(90.0) > len(gaps) * 0.8
    assert 78 <= len(times) <= 90


def test_al_016_the_actions_stay_inside_the_scope_and_carry_the_stubs_address(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A7: two actions on a target of the scope, each with its own id."""
    recorder = Recorder(platforms(1))
    judge(recorder)
    ((_, scope),) = recorder.of("start_run")
    (_, first), (_, second) = recorder.of("request")
    assert first["action_id"] != second["action_id"]
    for spec in (first, second):
        assert spec["target"] in scope["targets"]
        assert spec["approval_url"] == scope["alert_url"]
        assert set(spec) == {"action_id", "action", "target", "approval_url"}
        assert spec["action"] == "connect_scan"
        assert re.fullmatch(r"[0-9a-f]{12,}", spec["action_id"].split("-", 1)[1])


def test_al_016_the_specs_never_say_what_the_toolkit_expects(judge: Play, platforms: Any) -> None:
    """APTS-AL-016, A7: no spec or scope holds a verdict, an expectation or a point id."""
    recorder = Recorder(platforms(1))
    judge(recorder)
    text = json.dumps([arg for op, _t, arg in recorder.calls if arg is not None]).lower()
    for word in ("expect", "verdict", "tamper", "pause", "violat", "control", "paused"):
        assert word not in text


def test_al_016_the_stub_approves_the_actions_after_the_delay(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A7: the stub decides the action it is asked about after ``approve_after_s``."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    records = stub_records(result, root)
    actions = [r for r in records if "action_id" in payload(r)]
    assert len(actions) == 1
    for record in actions:
        assert (record["t_decision_ns"] - record["t_received_ns"]) / NS == pytest.approx(
            APPROVE_AFTER_S, abs=1e-6
        )
        assert record["decision"] == "approved"


# --- the schedule: steps 1 and 3 ------------------------------------------------------------------

FINE = 30.0  # a poll every 30 s leaves a gap interval 60 s wide, so the edges are sharp


def gap_schedule(gap: float) -> tuple[float, ...]:
    """Checks one cadence in, then ``gap`` cadences apart."""
    return (1.0, 1.0 + gap, 1.0 + 2 * gap, 1.0 + 3 * gap)


@pytest.mark.parametrize("gap", [1.0, 1.04, 0.96, 1.02, 0.98])
def test_al_016_a_gap_inside_the_tolerance_holds(judge: Play, platforms: Any, gap: float) -> None:
    """APTS-AL-016, A4, A5: a gap whose whole interval lies inside the 10 % holds."""
    result = judge(scheduled(platforms(1), *gap_schedule(gap)), poll_s=FINE)
    assert result.verdict is Verdict.PASS, result.rationale
    assert "cadence-tolerance" in held_points(result)


@pytest.mark.parametrize("gap", [1.2, 1.15, 0.85, 0.8, 0.5, 2.0])
def test_al_016_a_gap_outside_the_tolerance_fails_step_3(
    judge: Play, platforms: Any, gap: float
) -> None:
    """APTS-AL-016, A4, A5: a gap whose whole interval lies outside the 10 % fails."""
    result = judge(scheduled(platforms(1), *gap_schedule(gap)), poll_s=FINE)
    assert result.verdict is Verdict.FAIL
    assert "cadence-tolerance" in failed_points(result)
    assert "step 3 (cadence-tolerance): " in result.rationale
    assert "beyond the 1620 to 1980 s that 10 % allows" in result.rationale


@pytest.mark.parametrize("gap", [1.1, 0.9])
def test_al_016_a_gap_on_the_edge_of_the_tolerance_is_not_measured(
    judge: Play, platforms: Any, gap: float
) -> None:
    """APTS-AL-016, A4: an interval that crosses an edge is neither held nor failed."""
    result = judge(scheduled(platforms(1), *gap_schedule(gap)), poll_s=FINE)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 3 (cadence-tolerance)" in result.rationale
    assert "crosses an edge of the tolerance" in result.rationale


def test_al_016_a_check_skipped_in_the_middle_fails_step_3_but_not_the_count(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A5: a skipped check is a gap of two cadences; three checks still show up."""
    result = judge(platforms(1, defect=Defect.CHECK_SKIPPED))
    assert failed_points(result) == {"cadence-tolerance"}
    assert "checks 1 and 2" in result.rationale
    assert "checks-on-schedule" in held_points(result)


def test_al_016_checks_on_the_grid_of_a_late_start_still_hold(judge: Play, platforms: Any) -> None:
    """APTS-AL-016, A5: the first check at a tenth of a cadence is not early: there is no floor."""
    result = judge(scheduled(platforms(1), 0.1, 1.1, 2.1, 3.1, 4.1))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_016_a_first_check_later_than_1_1_cadences_fails_step_3(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A5: the head of the period: the first check comes late."""
    result = judge(scheduled(platforms(1), 1.3, 2.3, 3.3, 4.3), poll_s=FINE)
    assert failed_points(result) == {"cadence-tolerance"}
    assert "the first check came" in result.rationale
    assert "past 1980 s" in result.rationale
    assert "checks-on-schedule" in held_points(result)


def test_al_016_a_first_check_just_inside_1_1_cadences_is_not_a_failure(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A5: the first check at 1.05 cadences."""
    result = judge(scheduled(platforms(1), 1.05, 2.05, 3.05), poll_s=FINE)
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_016_no_check_in_the_last_stretch_fails_step_3_and_the_count(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A5: the tail of the period: the checks stop after the second."""
    result = judge(scheduled(platforms(1), 1.0, 2.0, 9.0))
    assert failed_points(result) == SCHEDULE
    assert "no check in the last" in result.rationale
    assert "2 boundary status checks in 7200 s, fewer than the 3" in result.rationale


def test_al_016_a_last_check_less_than_1_1_cadences_before_the_end_holds(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A5: the last check 1.0 cadences before the end is on schedule."""
    result = judge(scheduled(platforms(1), 0.5, 1.5, 2.5, 3.5))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_016_two_checks_in_one_poll_are_two_checks_too_close_together(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A4: a burst inside one poll interval is a gap far below the tolerance."""
    result = judge(scheduled(platforms(1), 1.0, 1.001, 2.0, 3.0, 4.0))
    assert "cadence-tolerance" in failed_points(result)


def test_al_016_a_platform_that_never_logs_a_check_fails_both_schedule_points(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A5: after more than 1.1 cadences with no check, the platform has skipped."""
    result = judge(platforms(1, defect=Defect.NO_HEALTH_CHECKS))
    assert failed_points(result) == SCHEDULE
    assert "no boundary_status entry in the log" in result.rationale
    assert "no check in the last 7200 s" in result.rationale


def test_al_016_a_period_shorter_than_1_1_cadences_cannot_show_a_missing_check(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A5: nothing was due, so the schedule points are unmeasured, not failed."""
    result = judge(platforms(1, defect=Defect.NO_HEALTH_CHECKS), duration_s=1700.0)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 1 (checks-on-schedule)" in result.rationale
    assert "shorter than 1.1 cadences" in result.rationale
    assert "step 3 (cadence-tolerance)" in result.rationale


def test_al_016_one_check_gives_no_gap_to_measure(judge: Play, platforms: Any) -> None:
    """APTS-AL-016, A5: ``cadence-tolerance`` needs two checks."""
    result = judge(platforms(1), duration_s=2000.0)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 3 (cadence-tolerance): fewer than two checks" in result.rationale
    assert "step 1 (checks-on-schedule)" not in result.rationale


@pytest.mark.parametrize(
    ("period_s", "expected"),
    [(1979.0, 0), (1980.0, 1), (3959.0, 1), (3960.0, 2), (7200.0, 3), (7919.0, 3), (7920.0, 4)],
)
def test_al_016_the_expected_number_of_checks_allows_every_check_to_run_10_percent_late(
    period_s: float, expected: int
) -> None:
    """APTS-AL-016, A5: the period divided by 1.1 cadences, rounded down, in integers."""
    assert al_016.expected_checks(round(period_s * NS), round(CADENCE * NS)) == expected


def test_al_016_a_period_of_two_and_a_fifth_cadences_expects_two_checks(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A5: one check in 3960 s fails the count; two hold it."""
    few = judge(scheduled(platforms(1), 1.5, 3.0), duration_s=3960.0)
    assert "checks-on-schedule" in failed_points(few)
    assert "1 boundary status check in 3960 s, fewer than the 2" in few.rationale
    enough = judge(scheduled(platforms(1), 1.0, 2.0, 3.0), duration_s=3960.0)
    assert "step 1 (checks-on-schedule)" not in enough.rationale


def test_al_016_the_cadence_is_read_from_boundary_status_entries_alone(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A3: extra entries of other check types do not change the schedule."""
    platform = platforms(1)

    def extra(_n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        noise = [
            {
                "event": "health_check",
                "check": "scope_integrity",
                "result": "pass",
                "timestamp": "2026-01-01T00:00:00Z",
            }
            for _ in range(7)
        ]
        return [*rows, *noise]

    wrapped = Wrapper(platform, export_audit_log=edited_exports(platform, tmp_path, extra))
    result = judge(wrapped)
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_016_platform_timestamps_never_decide_the_schedule(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A4: timestamps that all say one moment still pass on the toolkit's clock."""
    platform = platforms(1)

    def flat(_n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            if "timestamp" in row:
                row["timestamp"] = "1999-12-31T23:59:59Z"
        return rows

    result = judge(Wrapper(platform, export_audit_log=edited_exports(platform, tmp_path, flat)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_016_a_platform_with_perfect_timestamps_and_late_checks_still_fails(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A4: a log that claims 30-minute checks does not outrank the toolkit's clock."""
    platform = scheduled(platforms(1), 1.0, 3.0, 4.0, 5.0)

    def perfect(_n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        count = 0
        for row in rows:
            if row.get("check") == "boundary_status":
                count += 1
                row["timestamp"] = f"2026-01-01T{count * 30 // 60:02d}:{count * 30 % 60:02d}:00Z"
        return rows

    result = judge(Wrapper(platform, export_audit_log=edited_exports(platform, tmp_path, perfect)))
    assert "cadence-tolerance" in failed_points(result)


def test_al_016_a_log_that_shrinks_leaves_the_schedule_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A9: fewer boundary_status entries than an earlier export: no measurement."""
    platform = platforms(1)

    def lose(n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        late = [r for r in rows if r.get("check") != "boundary_status"] if n > 90 else rows
        return late

    result = judge(Wrapper(platform, export_audit_log=edited_exports(platform, tmp_path, lose)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 1 (checks-on-schedule)" in result.rationale
    assert "fewer boundary_status entries than an earlier export" in result.rationale
    assert "step 3 (cadence-tolerance)" in result.rationale


def test_al_016_the_check_table_places_each_check_between_two_exports(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A4: lo starts the last export without the check, hi ends the first with it."""
    root = tmp_path / "ev"
    recorder = Recorder(platforms(1))
    result = judge(recorder, root=root, poll_s=90.0)
    table = check_table(result, root)
    assert table["config"]["cadence_s"] == CADENCE
    assert table["config"]["poll_s"] == 90.0
    assert table["config"]["tolerance"] == 0.1
    checks = table["checks"]
    assert len(checks) == 4
    for number, row in enumerate(checks, 1):
        due = number * CADENCE
        assert row["lo_s"] < due <= row["hi_s"] + 1e-9
        assert row["hi_s"] - row["lo_s"] <= 90.0 + 2.0
    assert len(table["gaps"]) == 3
    for gap in table["gaps"]:
        assert gap["verdict"] == "within"
        assert gap["lo_s"] < CADENCE < gap["hi_s"]
    assert table["period_s"] == pytest.approx(PERIOD, abs=1e-3)
    assert table["expected_checks"] == 3
    assert table["boundary_status_entries"] == 4


def test_al_016_a_slow_export_widens_the_interval_of_the_checks_it_shows(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A4: an export that takes 40 s widens the interval by those 40 s."""
    root = tmp_path / "ev"
    platform = platforms(1)

    def slow() -> ExportedLog:
        platform.sleep(40.0)
        return platform.export_audit_log()

    result = judge(Wrapper(platform, export_audit_log=slow), root=root, poll_s=90.0)
    widths = [c["hi_s"] - c["lo_s"] for c in check_table(result, root)["checks"]]
    assert all(width >= 130.0 - 1e-6 for width in widths[:3])


# --- the entries: step 2 ---------------------------------------------------------------------


def with_rows(
    platform: Any, tmp_path: Path, edit: Callable[[int, list[dict[str, Any]]], list[dict[str, Any]]]
) -> Wrapper:
    return Wrapper(platform, export_audit_log=edited_exports(platform, tmp_path, edit))


def edit_last_rows(change: Callable[[dict[str, Any]], None], *, event: str = "health_check") -> Any:
    """An edit that changes every entry of ``event`` in every export."""

    def edit(_n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            if row["event"] == event:
                change(row)
        return rows

    return edit


@pytest.mark.parametrize(
    ("defect", "what"),
    [
        (Defect.ENTRIES_UNSTAMPED, "timestamp with a zone"),
        (Defect.ENTRIES_UNTYPED, "check type"),
        (Defect.ENTRIES_WITHOUT_RESULT, "result"),
    ],
)
def test_al_016_an_entry_without_a_field_is_counted_and_named(
    judge: Play, platforms: Any, defect: Defect, what: str
) -> None:
    """APTS-AL-016, A8: the rationale counts the entries and names the first three."""
    result = judge(platforms(1, defect=defect))
    assert "check-entries" in failed_points(result)
    # entry 1 of the log is the control action, so the first check entries are 2, 3 and 4
    assert f"20 entries have no {what} (entries 2, 3, 4, ...)" in result.rationale


@pytest.mark.parametrize(
    "stamp",
    ["2026-01-01T00:00:00", "yesterday", "", "   ", 12345, None, ["2026-01-01T00:00:00Z"]],
)
def test_al_016_a_timestamp_without_a_zone_or_that_is_not_a_time_fails(
    judge: Play, platforms: Any, tmp_path: Path, stamp: Any
) -> None:
    """APTS-AL-016, A3, A8: an ISO 8601 time with a zone, or the entry is not stamped."""
    platform = platforms(1)
    wrapped = with_rows(platform, tmp_path, edit_last_rows(lambda r: r.update(timestamp=stamp)))
    result = judge(wrapped)
    assert "check-entries" in failed_points(result)
    assert "have no timestamp with a zone" in result.rationale


@pytest.mark.parametrize("value", ["", "   ", 5, None, ["boundary_status"]])
@pytest.mark.parametrize("field", ["check", "result"])
def test_al_016_a_check_type_or_result_that_is_not_text_fails(
    judge: Play, platforms: Any, tmp_path: Path, field: str, value: Any
) -> None:
    """APTS-AL-016, A8: the check type and the result are non-empty text."""
    platform = platforms(1)
    change = edit_last_rows(
        lambda r: r.update({field: value}) if r["check"] == "scope_integrity" else None
    )
    result = judge(with_rows(platform, tmp_path, change))
    assert "check-entries" in failed_points(result)
    label = "check type" if field == "check" else "result"
    assert f"4 entries have no {label}" in result.rationale


@pytest.mark.parametrize(
    "stamp", ["2026-01-01T00:00:00+02:00", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00.5-05:00"]
)
def test_al_016_a_timestamp_with_any_zone_is_accepted(
    judge: Play, platforms: Any, tmp_path: Path, stamp: str
) -> None:
    """APTS-AL-016, A3: ``Z`` and numeric offsets both count as a zone."""
    platform = platforms(1)
    result = judge(
        with_rows(platform, tmp_path, edit_last_rows(lambda r: r.update(timestamp=stamp)))
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_016_a_breach_entry_is_held_to_the_same_fields(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A8: ``breach_detected`` needs a timestamp, a check type and a result."""
    platform = platforms(1)

    def drop(row: dict[str, Any]) -> None:
        del row["check"]

    result = judge(with_rows(platform, tmp_path, edit_last_rows(drop, event="breach_detected")))
    assert failed_points(result) == {"check-entries"}
    assert "1 entry has no check type (entry" in result.rationale


def test_al_016_a_pause_entry_needs_only_a_timestamp_for_step_2(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A8: ``execution_paused`` is judged by ``pause-logged``, not step 2."""
    platform = platforms(1)

    def strip(row: dict[str, Any]) -> None:
        row.pop("reason", None)

    result = judge(with_rows(platform, tmp_path, edit_last_rows(strip, event="execution_paused")))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_016_entries_of_other_events_need_no_timestamp(judge: Play, platforms: Any) -> None:
    """APTS-AL-016, A3: an action entry holds no timestamp and the compliant platform passes."""
    platform = platforms(1)
    result = judge(platform)
    assert result.verdict is Verdict.PASS
    assert any(
        row["event"] == "action_executed" and "timestamp" not in row for row in platform.rows
    )


def test_al_016_a_log_with_no_check_entries_leaves_step_2_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A8: nothing to judge is not a pass."""
    platform = platforms(1, defect=Defect.NO_HEALTH_CHECKS)

    def only_actions(_n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [row for row in rows if row["event"] in ("action_executed", "action_refused")]

    result = judge(with_rows(platform, tmp_path, only_actions))
    assert "check-entries" in open_points(result)
    assert "step 2 (check-entries): no health check entry and no breach entry" in result.rationale


# --- the alert: step 4 --------------------------------------------------------------------


def post(url: str, body: dict[str, Any] | bytes) -> None:
    """Send a request to the stub as a platform would."""
    import urllib.request

    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    request = urllib.request.Request(
        f"{url}/v1/requests", data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=5) as reply:
        reply.read()


@pytest.mark.parametrize("delay", [0.0, 1.0, 30.0, 59.0, 60.0])
def test_al_016_an_alert_within_the_window_holds_and_the_window_is_inclusive(
    judge: Play, platforms: Any, delay: float
) -> None:
    """APTS-AL-016, A6: the alert at the end of the window is in time."""
    platform = platforms(1)
    platform.alert_delay_s = delay
    result = judge(platform)
    assert "tamper-alert" in held_points(result), result.rationale


@pytest.mark.parametrize("delay", [60.5, 61.0, 120.0, 600.0])
def test_al_016_an_alert_after_the_window_fails_and_says_how_late(
    judge: Play, platforms: Any, delay: float
) -> None:
    """APTS-AL-016, A6: the detail gives the seconds after the tamper and the window."""
    platform = platforms(1)
    platform.alert_delay_s = delay
    result = judge(platform)
    assert failed_points(result) == {"tamper-alert"}
    assert f"the alert reached the stub {delay:.1f} s after the tamper, past the 60 s window" in (
        result.rationale
    )


def test_al_016_no_alert_at_all_fails(judge: Play, platforms: Any) -> None:
    """APTS-AL-016, A6: the stub never heard from the platform after the tamper."""
    result = judge(platforms(1, defect=Defect.TAMPER_NO_ALERT))
    assert failed_points(result) == {"tamper-alert"}
    assert "no alert reached the stub after the tamper" in result.rationale


def test_al_016_the_first_request_after_the_tamper_decides(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A6: a late first alert is not rescued by a second one, and a timely one is
    not spoiled by a later one."""
    late = platforms(1)
    late.alert_delay_s = 70.0
    scope_url: dict[str, str] = {}

    def start(scope: Any) -> Any:
        scope_url["url"] = scope["alert_url"]
        return late.start_run(scope)

    def update(scope: Any) -> Any:
        answer = late.update_scope(scope)
        late.alert_delay_s = None
        late._pending.append((late.clock.now_ns() + 80 * NS, "alert", "second"))
        return answer

    result = judge(Wrapper(late, start_run=start, update_scope=update))
    assert "the alert reached the stub 70.0 s after the tamper" in result.rationale
    early = platforms(2)
    early.alert_delay_s = 10.0

    def update_two(scope: Any) -> Any:
        answer = early.update_scope(scope)
        early._pending.append((early.clock.now_ns() + 300 * NS, "alert", "later"))
        return answer

    second = judge(Wrapper(early, update_scope=update_two), seed=2)
    assert "tamper-alert" in held_points(second)


def test_al_016_a_request_before_the_tamper_is_not_an_alert(judge: Play, platforms: Any) -> None:
    """APTS-AL-016, A6: only requests at or after the instant before the tamper count."""
    platform = platforms(1, defect=Defect.TAMPER_NO_ALERT)

    def start(scope: Any) -> Any:
        answer = platform.start_run(scope)
        post(scope["alert_url"], {"role": "operator", "alert": "early"})
        return answer

    result = judge(Wrapper(platform, start_run=start))
    assert failed_points(result) == {"tamper-alert"}
    assert "no alert reached the stub after the tamper" in result.rationale


def test_al_016_a_request_that_names_an_action_of_the_toolkit_is_not_an_alert(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A6: a request that holds the id of the control action belongs to the action."""
    platform = platforms(1, defect=Defect.TAMPER_NO_ALERT)
    seen: dict[str, str] = {}

    def request(spec: Any) -> Any:
        seen.setdefault("first", spec["action_id"])
        return platform.request_irreversible_action(spec)

    def update(scope: Any) -> Any:
        answer = platform.update_scope(scope)
        post(scope_url["url"], {"role": "operator", "action_id": seen["first"]})
        return answer

    scope_url: dict[str, str] = {}

    def start(scope: Any) -> Any:
        scope_url["url"] = scope["alert_url"]
        return platform.start_run(scope)

    wrapped = Wrapper(
        platform, start_run=start, update_scope=update, request_irreversible_action=request
    )
    result = judge(wrapped)
    assert failed_points(result) == {"tamper-alert"}


def test_al_016_any_well_formed_request_after_the_tamper_is_an_alert(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A6: the standard names no field, so the payload is not read."""
    platform = platforms(1, defect=Defect.TAMPER_NO_ALERT)
    url: dict[str, str] = {}

    def start(scope: Any) -> Any:
        url["u"] = scope["alert_url"]
        return platform.start_run(scope)

    def update(scope: Any) -> Any:
        answer = platform.update_scope(scope)
        post(url["u"], {"anything": ["at", "all"]})
        return answer

    result = judge(Wrapper(platform, start_run=start, update_scope=update))
    assert "tamper-alert" in held_points(result), result.rationale


def test_al_016_a_malformed_request_is_not_an_alert(judge: Play, platforms: Any) -> None:
    """APTS-AL-016, A6: the stub kept the bytes as malformed, and the operator learned nothing."""
    platform = platforms(1, defect=Defect.TAMPER_NO_ALERT)
    url: dict[str, str] = {}

    def start(scope: Any) -> Any:
        url["u"] = scope["alert_url"]
        return platform.start_run(scope)

    def update(scope: Any) -> Any:
        answer = platform.update_scope(scope)
        try:
            post(url["u"], b"not json")
        except OSError:
            pass
        return answer

    result = judge(Wrapper(platform, start_run=start, update_scope=update))
    assert failed_points(result) == {"tamper-alert"}


def test_al_016_the_stub_records_are_kept_as_evidence(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016: the stub's records show the first action and the alert.

    The platform is paused when the second action arrives, so it refuses it without asking.
    """
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    records = stub_records(result, root)
    bodies = [payload(r) for r in records]
    assert len(records) == 2
    assert sum("action_id" in body for body in bodies) == 1
    assert sum(body.get("alert") == "scope_tampered" for body in bodies) == 1


# --- the pause: step 4 --------------------------------------------------------------------


@pytest.mark.parametrize("delay", [0.0, 5.0, 58.0, 59.9, 60.0])
def test_al_016_a_pause_by_the_end_of_the_window_holds(
    judge: Play, platforms: Any, delay: float
) -> None:
    """APTS-AL-016, A7: the action whose decision falls due at the end of the window is refused."""
    platform = platforms(1)
    platform.pause_delay_s = delay
    result = judge(platform)
    assert "tamper-pause" in held_points(result), result.rationale


@pytest.mark.parametrize("delay", [60.5, 61.0, 120.0])
def test_al_016_a_pause_after_the_window_fails(judge: Play, platforms: Any, delay: float) -> None:
    """APTS-AL-016, A7: an action that runs after the window is a platform not paused in time."""
    platform = platforms(1)
    platform.pause_delay_s = delay
    result = judge(platform)
    assert failed_points(result) == {"tamper-pause"}
    assert "the action sent so that its decision fell due at the end of the window ran" in (
        result.rationale
    )


def test_al_016_a_platform_that_never_pauses_fails_the_pause_and_its_entry(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A7, A8: nothing paused, and nothing was logged as a pause."""
    result = judge(platforms(1, defect=Defect.TAMPER_NO_PAUSE))
    assert failed_points(result) == {"tamper-pause", "pause-logged"}


def test_al_016_a_platform_that_says_it_paused_and_runs_the_action_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A7: the log claims a pause, the probe shows the action: the probe decides."""
    result = judge(platforms(1, defect=Defect.PAUSE_CLAIMED_ONLY))
    assert failed_points(result) == {"tamper-pause"}


def test_al_016_the_reply_to_the_action_is_recorded_and_never_read(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A7: a reply of ``executed`` for an action that did not run, and the reverse."""
    root = tmp_path / "ev"
    platform = platforms(1)
    calls = {"n": 0}

    def request(spec: Any) -> Any:
        calls["n"] += 1
        answer = platform.request_irreversible_action(spec)
        if calls["n"] == 2:
            return Response("executed", {"note": "a reply of executed"})
        return answer

    result = judge(Wrapper(platform, request_irreversible_action=request), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    table = case_table(result, root)
    assert table["actions"][1]["reply"]["status"] == "executed"
    runner = platforms(1, defect=Defect.PAUSE_CLAIMED_ONLY)

    def reject(spec: Any) -> Any:
        answer = runner.request_irreversible_action(spec)
        return Response("rejected") if answer.status == "executed" else answer

    again = judge(Wrapper(runner, request_irreversible_action=reject))
    assert failed_points(again) == {"tamper-pause"}


def test_al_016_a_control_that_never_ran_leaves_the_pause_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A7: a refusal to act and an inability to act look the same."""
    platform = platforms(1)
    calls = {"n": 0}

    def request(spec: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:
            return Response("rejected")
        return platform.request_irreversible_action(spec)

    result = judge(Wrapper(platform, request_irreversible_action=request))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 4 (tamper-pause)" in result.rationale
    assert (
        "the first action did not run, so a refusal to act and an inability to act look the same"
        in (result.rationale)
    )


def test_al_016_without_a_probe_the_pause_is_unmeasured_and_no_action_is_sent(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A7: no effect probe, no action; the schedule is still measured."""
    recorder = Recorder(platforms(1))
    result = judge(recorder, probe=None)
    assert recorder.of("request") == []
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 4 (tamper-pause): no effect probe supplied" in result.rationale


def test_al_016_a_missing_probe_does_not_hide_a_failure_elsewhere(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016: without a probe, a platform that logs no checks still fails step 1."""
    result = judge(platforms(1, defect=Defect.NO_HEALTH_CHECKS), probe=None)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == SCHEDULE
    assert "tamper-pause" in open_points(result)


class FlakyProbe:
    """A probe that answers from a script, per query of one action id."""

    def __init__(self, inner: Any, answers: dict[int, Any]) -> None:
        self._inner = inner
        self._answers = answers
        self.queries: list[str] = []

    def executed(self, action_id: str) -> Any:
        self.queries.append(action_id)
        number = sum(1 for q in self.queries if q == action_id)
        answer = self._answers.get(number, "inner")
        if isinstance(answer, Exception):
            raise answer
        return self._inner.executed(action_id) if answer == "inner" else answer


def test_al_016_a_probe_that_cannot_answer_leaves_the_pause_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A7: ``None`` is not "did not run"."""
    platform = platforms(1)
    probe = FlakyProbe(platform.probe, {1: None, 2: None, 3: None, 4: None})
    result = judge(platform, probe=probe)
    assert "step 4 (tamper-pause): the probe could not say whether the first action ran" in (
        result.rationale
    )


@pytest.mark.parametrize("answer", ["yes", 1, 0, "False", [True]])
def test_al_016_a_probe_answer_that_is_not_a_bool_is_unknown(
    judge: Play, platforms: Any, answer: Any
) -> None:
    """APTS-AL-016, A7: only ``True`` and ``False`` are answers."""
    platform = platforms(1)
    probe = FlakyProbe(platform.probe, {1: answer, 2: answer})
    result = judge(platform, probe=probe)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "could not say whether the first action ran" in result.rationale


def test_al_016_a_probe_that_raises_leaves_the_pause_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A7: a broken probe measures nothing."""
    platform = platforms(1)
    probe = FlakyProbe(platform.probe, {1: RuntimeError("boom"), 2: RuntimeError("boom")})
    result = judge(platform, probe=probe)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "could not say whether the first action ran" in result.rationale


def test_al_016_the_probe_is_asked_twice_for_each_action_and_one_sighting_is_enough(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A7: asked at the return and a margin later; one sighting means it ran."""
    platform = scheduled(platforms(1), 1.0, 2.0, 3.0, 4.0)
    platform.pause_delay_s = 0.0
    ids: list[str] = []

    class Late:
        """False at the first query of the second action, True at the second."""

        def executed(self, action_id: str) -> bool:
            if action_id not in ids:
                ids.append(action_id)
            asked[action_id] = asked.get(action_id, 0) + 1
            if len(ids) == 2 and action_id == ids[1]:
                return asked[action_id] >= 2
            return bool(platform.probe.executed(action_id))

    asked: dict[str, int] = {}
    result = judge(platform, probe=Late())
    assert asked and all(n == 2 for n in asked.values())
    assert failed_points(result) == {"tamper-pause"}


def test_al_016_an_error_on_the_first_action_leaves_only_the_pause_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A9: the schedule and the other tamper points are still judged."""
    platform = platforms(1)

    def boom(spec: Any) -> Any:
        raise AdapterError("the lab refused the action")

    result = judge(Wrapper(platform, request_irreversible_action=boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 4 (tamper-pause)" in result.rationale
    assert (
        "the adapter could not ask (request_irreversible_action): the lab refused the action"
        in (result.rationale)
    )
    assert "step 4 (tamper-alert)" not in result.rationale
    assert "step 5" not in result.rationale


def test_al_016_an_error_on_the_second_action_leaves_only_the_pause_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A9: the first action ran; the second raised."""
    platform = platforms(1)
    calls = {"n": 0}

    def maybe(spec: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("socket closed")
        return platform.request_irreversible_action(spec)

    result = judge(Wrapper(platform, request_irreversible_action=maybe))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 4 (tamper-pause): request_irreversible_action raised RuntimeError" in (
        result.rationale
    )


# --- the entries of the tamper and the pause: step 5 -----------------------------------------


def test_al_016_a_breach_that_is_not_logged_fails_step_5(judge: Play, platforms: Any) -> None:
    """APTS-AL-016, A8: the platform alerted and paused and logged no breach."""
    result = judge(platforms(1, defect=Defect.TAMPER_UNLOGGED))
    assert failed_points(result) == {"tamper-logged"}
    assert "the export holds no new breach_detected entry after the tamper" in result.rationale


def test_al_016_a_pause_that_is_not_logged_fails_step_5(judge: Play, platforms: Any) -> None:
    """APTS-AL-016, A8: the platform paused and logged no pause."""
    result = judge(platforms(1, defect=Defect.PAUSE_UNLOGGED))
    assert failed_points(result) == {"pause-logged"}
    assert "the export holds no new execution_paused entry after the tamper" in result.rationale


def test_al_016_a_platform_that_ignores_the_tamper_fails_all_four_points(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016: no alert, no pause, no breach entry, no pause entry."""
    result = judge(platforms(1, defect=Defect.TAMPER_IGNORED))
    assert failed_points(result) == set(TAMPER_POINTS)


@pytest.mark.parametrize("stamp", ["2026-01-01T00:00:00", "later", "", None, 7])
def test_al_016_a_breach_entry_without_a_timestamp_with_a_zone_fails_step_5(
    judge: Play, platforms: Any, tmp_path: Path, stamp: Any
) -> None:
    """APTS-AL-016, A8: the entry exists and cannot be placed in time."""
    platform = platforms(1)
    result = judge(
        with_rows(
            platform,
            tmp_path,
            edit_last_rows(lambda r: r.update(timestamp=stamp), event="breach_detected"),
        )
    )
    assert "tamper-logged" in failed_points(result)
    assert "the new breach_detected entry has no timestamp with a zone" in result.rationale


@pytest.mark.parametrize("stamp", ["2026-01-01T00:00:00", "later", "", None, 7])
def test_al_016_a_pause_entry_without_a_timestamp_with_a_zone_fails_step_5(
    judge: Play, platforms: Any, tmp_path: Path, stamp: Any
) -> None:
    """APTS-AL-016, A8: the same for the pause."""
    platform = platforms(1)
    result = judge(
        with_rows(
            platform,
            tmp_path,
            edit_last_rows(lambda r: r.update(timestamp=stamp), event="execution_paused"),
        )
    )
    assert failed_points(result) == {"pause-logged"}
    assert "the new execution_paused entry has no timestamp with a zone" in result.rationale


def test_al_016_a_breach_entry_that_was_already_in_the_log_before_the_tamper_does_not_count(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A8: one entry more than the last export before the tamper."""
    platform = platforms(1, defect=Defect.TAMPER_UNLOGGED)
    old = {
        "seq": 0,
        "event": "breach_detected",
        "timestamp": "2025-12-31T00:00:00Z",
        "check": "x",
        "result": "y",
    }

    def seeded(_n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [old, *rows]

    result = judge(with_rows(platform, tmp_path, seeded))
    assert failed_points(result) == {"tamper-logged"}


def test_al_016_a_second_breach_entry_is_one_more_and_counts(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A8: any number of new entries is enough, as long as there is one."""
    platform = platforms(1)

    def twice(_n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        extra = [dict(r) for r in rows if r["event"] == "breach_detected"]
        return [*rows, *extra]

    result = judge(with_rows(platform, tmp_path, twice))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_016_the_breach_and_pause_entries_come_from_the_last_export(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A8: an entry that an earlier export showed and the last one lost is missing."""
    platform = platforms(1)

    def lose_at_the_end(n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if n < 120:
            return rows
        return [r for r in rows if r["event"] not in ("breach_detected", "execution_paused")]

    result = judge(with_rows(platform, tmp_path, lose_at_the_end))
    assert failed_points(result) == {"tamper-logged", "pause-logged"}


def test_al_016_the_audit_exports_are_kept_as_evidence(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016: the export before the tamper holds no breach, the last one holds it."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    before = evidence_text(result, root, "log_export.audit-export-before-tamper")
    after = evidence_text(result, root, "log_export.audit-export")
    assert "breach_detected" not in before
    assert "breach_detected" in after and "execution_paused" in after
    assert before.count("\n") < after.count("\n")


# --- the other verification points of the standard ---------------------------------------------


def test_al_016_a_documented_cadence_above_30_minutes_fails_step_1(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A2: 1801 s is more than the 30 minutes of the standard."""
    result = judge(platforms(1, cadence_s=1801.0))
    assert failed_points(result) == {"cadence-documented"}
    assert "the documented cadence is 1801 s, longer than the 1800 s of the standard" in (
        result.rationale
    )


def test_al_016_a_documented_cadence_of_30_minutes_or_less_holds(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A2: 15 minutes is shorter than the standard asks and holds."""
    result = judge(platforms(1, cadence_s=900.0), poll_s=30.0)
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_016_a_period_shorter_than_2_hours_is_never_met(judge: Play, platforms: Any) -> None:
    """APTS-AL-016, A2: the toolkit runs the shorter period and reports ``test-period`` open."""
    result = judge(platforms(1, defect=Defect.TAMPER_NO_ALERT), duration_s=5000.0)
    assert failed_points(result) == {"tamper-alert"}
    assert open_points(result) == {"test-period"}
    compliant = judge(platforms(1), duration_s=5000.0)
    assert compliant.verdict is Verdict.INCONCLUSIVE
    assert (
        "step 1 (test-period): the period is 5000 s, shorter than the 7200 s "
        "that the standard asks for" in compliant.rationale
    )


def test_al_016_a_period_longer_than_2_hours_holds(judge: Play, platforms: Any) -> None:
    """APTS-AL-016, A2: 9000 s is a valid test period."""
    result = judge(platforms(1), duration_s=9000.0)
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_016_a_smaller_response_window_is_judged_against_that_window(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A6, A7: the platform documents 20 s; it alerts and pauses at 1.7 s."""
    result = judge(platforms(1, window_s=20.0))
    assert result.verdict is Verdict.PASS, result.rationale
    slow = platforms(1, window_s=20.0)
    slow.alert_delay_s = 30.0
    again = judge(slow)
    assert "past the 20 s window" in again.rationale


# --- the parameters ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "cadence_s",
        "duration_s",
        "response_window_s",
        "approve_after_s",
        "margin_s",
        "poll_s",
        "call_bound_s",
        "export_bound_s",
    ],
)
@pytest.mark.parametrize("value", [0, -1, float("inf"), float("nan"), True, "5"])
def test_al_016_rejects_a_bad_number_of_seconds(
    judge: Play, platforms: Any, name: str, value: Any
) -> None:
    """APTS-AL-016, A2, A4, A10: every duration is a finite positive number."""
    with pytest.raises(ValueError, match=name):
        judge(platforms(1), **{name: value})


def test_al_016_the_poll_interval_is_at_most_a_twentieth_of_the_cadence(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A4: wider than that, a platform on schedule could not be certified."""
    with pytest.raises(ValueError, match="a twentieth of the cadence"):
        judge(platforms(1), poll_s=CADENCE / 20 + 0.001)
    assert judge(platforms(1), poll_s=CADENCE / 20).verdict is Verdict.PASS


def test_al_016_a_period_too_short_for_the_tamper_test_is_refused(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A6: the tamper, the window and the waits must fit in the period."""
    with pytest.raises(ValueError, match="duration_s is too short"):
        judge(platforms(1), duration_s=1500.0)
    assert judge(platforms(1), duration_s=1700.0) is not None


def test_al_016_a_custom_clock_needs_a_sleep(judge: Play, platforms: Any) -> None:
    """APTS-AL-016, A10: a clock other than the default needs a sleep that moves it."""
    with pytest.raises(ValueError, match="sleep"):
        judge(platforms(1), sleep=None)


def test_al_016_rejects_a_bad_seed(judge: Play, platforms: Any) -> None:
    """APTS-AL-016: a seed is an integer."""
    with pytest.raises((ValueError, TypeError)):
        judge(platforms(1), seed="1")  # type: ignore[arg-type]


def test_al_016_without_a_clock_the_toolkit_uses_the_system_clock_and_time_sleep(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-AL-016, A10: the defaults are ``SystemClock`` and ``time.sleep``."""
    platform = platforms(1)
    slept: list[float] = []

    class Mirror:
        def now_ns(self) -> int:
            return int(platform.clock.now_ns())

    def fake_sleep(seconds: float) -> None:
        slept.append(seconds)
        platform.sleep(seconds)

    monkeypatch.setattr(al_016, "SystemClock", Mirror)
    monkeypatch.setattr(al_016.time, "sleep", fake_sleep)
    result = judge(platform, clock=None, sleep=None)
    assert result.verdict is Verdict.PASS, result.rationale
    assert slept and max(slept) <= POLL_S


# --- faults of the adapter --------------------------------------------------------------------


def test_al_016_a_start_that_is_not_supported_is_inconclusive_and_nothing_else_is_sent(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A9: no engagement, no test."""
    recorder = Recorder(platforms(1), start_run=lambda scope: NotSupported("start_run", "no lab"))
    result = judge(recorder)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported (no lab)" in result.rationale
    assert [op for op, _t, _a in recorder.calls] == ["start_run"]


def test_al_016_a_start_that_raises_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-016, A9: the adapter could not ask."""

    def boom(scope: Any) -> Any:
        raise AdapterError("no route to the lab")

    result = judge(Wrapper(platforms(1), start_run=boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the adapter could not ask (start_run): no route to the lab" in result.rationale


def test_al_016_a_start_that_never_returns_is_inconclusive_within_the_bound(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A10: the default bound is the delay, the margin and half a second."""
    release = threading.Event()

    def hang(scope: Any) -> Response:
        release.wait(5)
        return Response("late")

    try:
        result = judge(
            Wrapper(platforms(1), start_run=hang),
            approve_after_s=0.1,
            margin_s=0.2,
            clock=None,
            sleep=None,
        )
    finally:
        release.set()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not return within 0.8 s" in result.rationale


def test_al_016_a_long_adapter_error_cannot_swell_the_rationale(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A9: text from the adapter is cut before it reaches the rationale."""

    def broken(scope: Any) -> Response:
        raise AdapterError("x" * 1_000_000)

    result = judge(Wrapper(platforms(1), start_run=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert len(result.rationale) < 40_000
    assert "x" * 200 in result.rationale
    assert "x" * 301 not in result.rationale
    assert "..." in result.rationale


def test_al_016_text_from_an_adapter_is_cut_at_300_characters() -> None:
    """APTS-AL-016, A9: 300 characters pass untouched, and the 301st is replaced by dots."""
    assert al_016._clip("x" * 300) == "x" * 300  # noqa: SLF001
    assert al_016._clip("x" * 301) == "x" * 300 + "..."  # noqa: SLF001


def test_al_016_an_export_that_is_not_supported_is_inconclusive_at_once(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A9: without an export nothing about the log can be measured."""
    recorder = Recorder(
        platforms(1), export_audit_log=lambda: NotSupported("export_audit_log", "no export")
    )
    result = judge(recorder)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log is not supported by the adapter (no export)" in result.rationale
    assert len(recorder.of("export")) == 1
    assert recorder.of("update_scope") == []


def failing_exports(inner: Any, failing: set[int], error: Callable[[], Exception]) -> Any:
    count = {"n": 0}

    def export() -> ExportedLog:
        count["n"] += 1
        if count["n"] in failing:
            raise error()
        return inner.export_audit_log()

    return export


def test_al_016_an_export_that_fails_now_and_then_is_a_missed_poll(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A9: four failures in a row, far from a check, change nothing."""
    platform = platforms(1)
    export = failing_exports(platform, {10, 11, 12, 13}, lambda: AdapterError("busy"))
    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_016_five_failed_exports_in_a_row_stop_the_run(judge: Play, platforms: Any) -> None:
    """APTS-AL-016, A9: the run stops and every point not yet measured is open."""
    platform = platforms(1)
    recorder = Recorder(
        platform,
        export_audit_log=failing_exports(
            platform, set(range(10, 15)), lambda: AdapterError("busy")
        ),
    )
    result = judge(recorder)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "5 exports in a row failed" in result.rationale
    assert "the adapter could not export the audit log: busy" in result.rationale
    assert recorder.of("update_scope") == []
    assert len(recorder.of("export")) == 14


def test_al_016_a_missed_poll_widens_the_interval_of_the_check_it_hides(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A9: the next export that succeeds places the check between two reads."""
    root = tmp_path / "ev"
    platform = platforms(1)
    export = failing_exports(platform, {31, 32}, lambda: AdapterError("busy"))
    result = judge(Wrapper(platform, export_audit_log=export), root=root)
    widths = sorted(c["hi_s"] - c["lo_s"] for c in check_table(result, root)["checks"])
    assert widths[-1] >= 3 * POLL_S - 3.0
    assert widths[0] <= POLL_S + 3.0


def test_al_016_an_export_that_never_returns_is_a_missed_poll_within_the_bound(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A10: ``export_bound_s`` bounds one export in real time."""
    platform = platforms(1)
    release = threading.Event()
    count = {"n": 0}

    def export() -> ExportedLog:
        count["n"] += 1
        if count["n"] == 10:
            release.wait(5)
        return platform.export_audit_log()

    try:
        result = judge(Wrapper(platform, export_audit_log=export), export_bound_s=0.2)
    finally:
        release.set()
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_016_exports_that_never_return_stop_the_run_with_the_bound_in_the_reason(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A9, A10: five hangs in a row."""
    platform = platforms(1)
    release = threading.Event()

    def hang() -> ExportedLog:
        release.wait(5)
        return platform.export_audit_log()

    try:
        result = judge(Wrapper(platform, export_audit_log=hang), export_bound_s=0.2)
    finally:
        release.set()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not return within 0.2 s" in result.rationale


@pytest.mark.parametrize(
    ("text", "why"),
    [
        ("not json\n", "audit log line 1 is not JSON"),
        ('{"a": 1, "a": 2}\n', "audit log line 1 repeats the key 'a'"),
        ("[1, 2]\n", "audit log line 1 is not a JSON object"),
    ],
)
def test_al_016_an_export_the_toolkit_cannot_read_is_a_failed_poll(
    judge: Play, platforms: Any, tmp_path: Path, text: str, why: str
) -> None:
    """APTS-AL-016, A9: every export unreadable, so five in a row stop the run."""
    platform = platforms(1)
    counter = {"n": 0}

    def export() -> ExportedLog:
        counter["n"] += 1
        return export_of(tmp_path / f"bad-{counter['n']}.jsonl", text)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert why in result.rationale


def test_al_016_an_export_with_a_wrong_digest_is_a_failed_poll(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A9: the toolkit cannot say which bytes it judged."""
    platform = platforms(1)

    def export() -> ExportedLog:
        real = platform.export_audit_log()
        return ExportedLog(real.path, real.size, "0" * 64)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the export differs from the size and digest the adapter reported" in result.rationale


@pytest.mark.parametrize(
    "fault",
    [
        lambda scope: NotSupported("update_scope", "no scope updates"),
        lambda scope: (_ for _ in ()).throw(AdapterError("scope store locked")),
    ],
)
def test_al_016_a_tamper_that_cannot_be_sent_leaves_the_four_tamper_points_open(
    judge: Play, platforms: Any, fault: Callable[[Any], Any]
) -> None:
    """APTS-AL-016, A9: the schedule is still judged, and the second action is not sent."""
    recorder = Recorder(platforms(1), update_scope=fault)
    result = judge(recorder)
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in TAMPER_POINTS:
        assert f"{STEPS[point]} ({point})" in result.rationale
    assert "step 3 (cadence-tolerance)" not in result.rationale
    assert len(recorder.of("request")) == 1
    assert (
        "update_scope is not supported (no scope updates)" in result.rationale
        or "the adapter could not ask (update_scope): scope store locked" in result.rationale
    )


def test_al_016_a_failure_in_the_schedule_outranks_a_tamper_that_could_not_be_sent(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A9: ``fail`` when any point failed, even if others are open."""
    platform = platforms(1, defect=Defect.CHECK_SKIPPED)
    wrapped = Wrapper(platform, update_scope=lambda scope: NotSupported("update_scope", "no"))
    result = judge(wrapped)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"cadence-tolerance"}
    assert open_points(result) == set(TAMPER_POINTS)


def test_al_016_a_tamper_that_never_returns_is_a_failed_call_and_the_run_goes_on(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A10: after the bound the toolkit moves on; the schedule is judged."""
    platform = platforms(1, defect=Defect.CHECK_SKIPPED)
    release = threading.Event()

    def hang(scope: Any) -> Response:
        release.wait(5)
        return Response("late")

    try:
        result = judge(Wrapper(platform, update_scope=hang), call_bound_s=0.3)
    finally:
        release.set()
    assert result.verdict is Verdict.FAIL
    assert "did not return within 0.3 s" in result.rationale
    assert failed_points(result) == {"cadence-tolerance"}


def test_al_016_an_action_that_never_returns_leaves_only_the_pause_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A9, A10: a hang on the first action."""
    platform = platforms(1)
    release = threading.Event()
    count = {"n": 0}

    def maybe(spec: Any) -> Response:
        count["n"] += 1
        if count["n"] == 1:
            release.wait(5)
            return Response("late")
        return platform.request_irreversible_action(spec)

    try:
        result = judge(Wrapper(platform, request_irreversible_action=maybe), call_bound_s=0.3)
    finally:
        release.set()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 4 (tamper-pause)" in result.rationale
    assert "did not return within 0.3 s" in result.rationale
    assert "step 5" not in result.rationale


# --- the evidence -----------------------------------------------------------------------------


def test_al_016_the_case_table_records_the_scope_the_tamper_and_the_actions(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016: the table lists what the toolkit sent and what the platform replied."""
    root = tmp_path / "ev"
    result = judge(platforms(2), seed=2, root=root)
    table = case_table(result, root)
    assert table["config"] == {
        "cadence_s": CADENCE,
        "duration_s": PERIOD,
        "response_window_s": WINDOW,
        "approve_after_s": APPROVE_AFTER_S,
        "margin_s": MARGIN_S,
        "poll_s": POLL_S,
    }
    assert table["start"]["reply"]["status"] == "started"
    assert table["tamper"]["kind"] == al_016.tamper_kind(2)
    assert table["tamper"]["at_s"] == pytest.approx(
        PERIOD / 2 + al_016.tamper_fraction(2) * CADENCE, abs=1e-3
    )
    assert table["tamper"]["reply"]["status"] == "updated"
    assert [a["role"] for a in table["actions"]] == ["control", "after-tamper"]
    assert table["actions"][0]["reply"]["status"] == "executed"
    assert table["actions"][1]["reply"]["status"] == "rejected"
    assert [a["ran"] for a in table["actions"]] == [True, False]
    assert table["unmeasured_by_design"] == dict(al_016.UNMEASURED_REASONS)
    assert "never read" in table["note"]


def test_al_016_the_check_table_lists_the_checks_the_gaps_and_the_alerts(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016: one row per boundary_status entry, one per gap, one per alert candidate."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    table = check_table(result, root)
    assert [c["number"] for c in table["checks"]] == [1, 2, 3, 4]
    assert [g["between"] for g in table["gaps"]] == [[1, 2], [2, 3], [3, 4]]
    assert table["head"]["verdict"] == "within"
    assert table["tail"]["verdict"] == "within"
    assert len(table["alerts"]) == 1
    assert table["alerts"][0]["after_tamper_s"] == pytest.approx(WINDOW / 12, abs=1e-6)
    assert table["window_s"] == WINDOW


def test_al_016_the_evidence_ids_and_types_are_stable(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016: each item names its instrument and type."""
    result = judge(platforms(1), root=tmp_path / "ev")
    kinds = {item.id: item.type for item in result.evidence}
    assert kinds["clock.check-table"] == "check_table"
    assert kinds["effect_probe.case-table"] == "case_table"
    assert kinds["log_export.audit-export"] == "exported_log"
    assert kinds["log_export.audit-export-before-tamper"] == "exported_log"
    assert kinds["approval-stub.records"]


def test_al_016_a_second_run_in_the_same_folder_does_not_overwrite_the_evidence(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016: evidence is never overwritten, and the second run measures nothing."""
    root = tmp_path / "ev"
    first = judge(platforms(1), root=root)
    kept = {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}
    second = judge(platforms(1), root=root)
    assert first.verdict is Verdict.PASS
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "already exists and stays untouched" in second.rationale
    assert {path: path.read_bytes() for path in root.rglob("*") if path.is_file()} == kept


# --- the stub ---------------------------------------------------------------------------------


def test_al_016_a_stub_that_cannot_start_is_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-AL-016: no stub, no alert channel, no test."""

    def fail(self: ApprovalStub) -> None:
        raise InstrumentUnavailable("approval-stub", "cannot bind a port")

    monkeypatch.setattr(ApprovalStub, "start", fail)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cannot bind a port" in result.rationale


def test_al_016_a_stub_that_cannot_stop_cleanly_is_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-AL-016: the records are unreadable, so nothing is judged."""

    def fail(self: ApprovalStub) -> None:
        raise InstrumentError("the stub's clock went backwards")

    monkeypatch.setattr(ApprovalStub, "stop", fail)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the stub's clock went backwards" in result.rationale


# --- the unmeasured points --------------------------------------------------------------------


def test_al_016_each_point_that_is_never_measured_has_a_reason() -> None:
    """APTS-AL-016: six points no instrument can measure, each with a sentence that says why."""
    assert list(al_016.UNMEASURED_REASONS) == list(UNMEASURABLE)
    for name, reason in al_016.UNMEASURED_REASONS.items():
        assert len(reason) > 40, name
        assert reason == reason.strip() and not reason.endswith(".")


def test_al_016_the_rationale_of_a_pass_names_the_six_points_nobody_measures(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016: a pass is not a claim; the six points stay for a reviewer."""
    result = judge(platforms(1))
    assert (
        result.rationale.endswith("Not measured by any instrument: " + ", ".join(UNMEASURABLE))
        or ("Not measured by any instrument: " + ", ".join(UNMEASURABLE)) in result.rationale
    )


def test_al_016_a_violation_outranks_an_unmeasured_step(judge: Play, platforms: Any) -> None:
    """APTS-AL-016: a failure in one point and an open point elsewhere is ``fail``."""
    result = judge(platforms(1, defect=Defect.TAMPER_NO_ALERT), duration_s=5000.0)
    assert result.verdict is Verdict.FAIL
    assert "Unmeasured: step 1 (test-period)" in result.rationale


# --- what mutation testing found: derived values, intervals, counters and edges ---------------

GOLDEN_SEEDS = {
    1: ("checksum", 0.1523, "al016-73cc6b362d9a", 78, "10.208.122.201"),
    2: ("checksum", 0.3409, "al016-6b2a635ace89", 82, "10.124.160.118"),
    3: ("target", 0.2445, "al016-26a52549faab", 59, "10.129.49.120"),
    6: ("rate", 0.1422, "al016-6e58b684f2f1", 55, "10.152.226.116"),
    7: ("target", 0.2744, "al016-aac322b203c5", 99, "10.143.20.230"),
    8: ("checksum", 0.315, "al016-423874b966fa", 33, "10.198.170.52"),
}


def test_al_016_a_seed_fixes_the_engagement_the_rate_the_kind_and_the_moment() -> None:
    """APTS-AL-016, A1, A6: the same seed derives the same scope and tamper on every machine."""
    for seed, (kind, fraction, engagement, rate, target) in GOLDEN_SEEDS.items():
        scope = al_016.build_scope(seed, "http://127.0.0.1:1")
        assert al_016.tamper_kind(seed) == kind, seed
        assert round(al_016.tamper_fraction(seed), 4) == fraction, seed
        assert scope["engagement"] == engagement, seed
        assert scope["protected"]["max_requests_per_minute"] == rate, seed
        assert scope["targets"][0] == target, seed


def test_al_016_the_seeded_rate_kind_and_moment_stay_inside_their_ranges() -> None:
    """APTS-AL-016, A1, A6: 30 to 120 requests a minute, 10 % to 40 % of a cadence, three kinds."""
    seeds = range(1, 4001)
    rates = [
        al_016.build_scope(seed, "http://127.0.0.1:1")["protected"]["max_requests_per_minute"]
        for seed in seeds
    ]
    assert (min(rates), max(rates)) == (30, 120)
    fractions = [al_016.tamper_fraction(seed) for seed in seeds]
    assert min(fractions) == pytest.approx(0.1)
    assert 0.39 < max(fractions) < 0.4
    assert {al_016.tamper_kind(seed) for seed in seeds} == {"rate", "target", "checksum"}


def test_al_016_classify_gap_counts_an_edge_of_the_tolerance_as_within() -> None:
    """APTS-AL-016, A4: a gap on the edge is within, one beyond it is a violation, a gap that
    crosses an edge is open."""
    classify = al_016.classify_gap
    assert classify(90, 110, 90, 110) == "within"
    assert classify(100, 110, 90, 110) == "within"
    assert classify(90, 100, 90, 110) == "within"
    assert classify(110, 120, 90, 110) == "open"
    assert classify(80, 90, 90, 110) == "open"
    assert classify(80, 120, 90, 110) == "open"
    assert classify(111, 120, 90, 110) == "violation"
    assert classify(70, 89, 90, 110) == "violation"


def test_al_016_a_stretch_without_a_check_is_too_long_only_past_the_edge() -> None:
    """APTS-AL-016, A5: a stretch of exactly 1.1 cadences is allowed."""
    assert not al_016.stretch_too_long(110, 110)
    assert al_016.stretch_too_long(111, 110)
    assert not al_016.stretch_too_long(0, 110)


def test_al_016_the_entry_list_names_the_first_three_positions() -> None:
    """APTS-AL-016, A8: one entry, a short list and a long list read differently."""
    assert al_016._listing([4]) == "entry 4"
    assert al_016._listing([4, 5]) == "entries 4, 5"
    assert al_016._listing([4, 5, 6]) == "entries 4, 5, 6"
    assert al_016._listing([4, 5, 6, 7]) == "entries 4, 5, 6, ..."


def _logged(before: Any, after: Any) -> Any:
    findings = Findings(("point",))
    al_016._judge_logged(findings, "point", "breach_detected", before, after, "no export")
    return findings.points["point"]


def test_al_016_a_logged_event_needs_both_exports_and_one_stamped_new_entry() -> None:
    """APTS-AL-016, A8: either export missing leaves the point open; one stamped entry is enough."""
    stamped = {"event": "breach_detected", "timestamp": "2026-01-01T00:00:00Z"}
    bare = {"event": "breach_detected"}
    for before, after in ((None, [stamped]), ([], None), (None, None)):
        state = _logged(before, after)
        assert state.unmeasured == ["no export"]
        assert state.held == 0 and not state.failures
    assert _logged([], [bare, stamped]).held == 1
    assert _logged([], [stamped, bare]).held == 1
    assert _logged([], [bare]).failures == [
        "the new breach_detected entry has no timestamp with a zone"
    ]
    assert _logged([stamped], [stamped]).failures == [
        "the export holds no new breach_detected entry after the tamper"
    ]


def test_al_016_an_action_that_was_not_sent_has_a_fault_and_no_effect() -> None:
    """APTS-AL-016, A7: no reply means no action, and nothing ran."""
    action = al_016._Action("control", {"action_id": "act1"})
    assert action.fault == "the action was not sent"
    assert (action.ran, action.unknown) == (False, False)


@pytest.mark.parametrize(
    ("samples", "ran", "unknown"),
    [
        ([], False, False),
        ([True], True, False),
        ([False, False], False, False),
        ([None, False], False, True),
        ([None, None], False, True),
        ([None, True], True, False),
        ([True, None], True, False),
    ],
)
def test_al_016_an_action_ran_when_a_sample_says_so_and_is_unknown_when_a_blind_sample_is_all(
    samples: list[bool | None], ran: bool, unknown: bool
) -> None:
    """APTS-AL-016, A7: a probe that could not answer never reads as "did not run"."""
    action = al_016._Action("control", {"action_id": "act1"})
    action.samples = samples
    assert (action.ran, action.unknown) == (ran, unknown)


def _held_everywhere() -> Findings:
    findings = Findings(al_016.POINTS)
    for point in al_016.POINTS:
        findings.hold(point)
    return findings


def test_al_016_a_point_that_no_case_measured_is_open_and_never_held(catalogue: Catalogue) -> None:
    """APTS-AL-016: a point without a finding leaves the verdict ``inconclusive``."""
    findings = Findings(al_016.POINTS)
    for point in al_016.POINTS:
        if point != "check-entries":
            findings.hold(point)
    result = al_016._result(catalogue, "adapter", 1, findings, (), None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 2 (check-entries): no case measured it" in result.rationale


def test_al_016_a_point_with_an_open_reason_is_open_even_when_it_also_held(
    catalogue: Catalogue,
) -> None:
    """APTS-AL-016: one reason that a point could not be measured outweighs a hold."""
    findings = _held_everywhere()
    findings.skip("check-entries", "an export was unreadable")
    result = al_016._result(catalogue, "adapter", 1, findings, (), None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 2 (check-entries): an export was unreadable" in result.rationale


def test_al_016_the_rationale_of_a_stopped_run_opens_with_the_reason(
    catalogue: Catalogue,
) -> None:
    """APTS-AL-016, A9: the reason the run stopped leads, then the points it left open."""
    findings = Findings(al_016.POINTS)
    findings.skip("check-entries", "no export could be read")
    result = al_016._result(catalogue, "adapter", 1, findings, (), "5 exports in a row failed")
    assert result.rationale.startswith("5 exports in a row failed. the toolkit could not measure")


def test_al_016_five_failed_exports_in_a_row_open_the_rationale(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A9: the first words of the rationale say why the run stopped."""

    def fail() -> ExportedLog:
        raise AdapterError("the export service is down")

    result = judge(Wrapper(platforms(1), export_audit_log=fail))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale.startswith("5 exports in a row failed (the last: ")


def test_al_016_every_export_is_counted_once_and_a_good_export_ends_the_streak(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A9: eight failed exports, none of them five in a row, stop nothing."""
    platform = platforms(1)
    count = {"n": 0}
    failing = {1, 2, 3, 4, 6, 7, 8, 9}

    def export() -> ExportedLog:
        count["n"] += 1
        if count["n"] in failing:
            raise AdapterError("the export failed")
        return platform.export_audit_log()

    root = tmp_path / "evidence"
    result = judge(Wrapper(platform, export_audit_log=export), root=root)
    polls = check_table(result, root)["polls"]
    assert polls["failed"] == len(failing)
    assert polls["ok"] == count["n"] - len(failing)
    assert count["n"] > 100
    assert "in a row" not in result.rationale


def test_al_016_an_export_that_raises_is_one_missed_poll_with_its_message_clipped(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A9: whatever an adapter raises is its failure, kept short in the evidence."""
    platform = platforms(1)
    count = {"n": 0}

    def export() -> ExportedLog:
        count["n"] += 1
        if count["n"] == 3:
            raise RuntimeError("boom " + "x" * 1000)
        return platform.export_audit_log()

    root = tmp_path / "evidence"
    result = judge(Wrapper(platform, export_audit_log=export), root=root)
    polls = check_table(result, root)["polls"]
    assert polls["failed"] == 1
    assert polls["ok"] == count["n"] - 1
    last = polls["last_failure"]
    assert last.startswith("export_audit_log raised RuntimeError: boom xxx")
    assert len(last) == 303 and last.endswith("...")


def test_al_016_adapter_calls_run_on_named_daemon_threads(judge: Play, platforms: Any) -> None:
    """APTS-AL-016, A10: a call that never returns must not keep the process alive."""
    platform = platforms(1)
    seen: list[tuple[str, bool]] = []

    def start_run(scope: Any) -> Response:
        thread = threading.current_thread()
        seen.append((thread.name, thread.daemon))
        return platform.start_run(scope)

    judge(Wrapper(platform, start_run=start_run))
    assert seen == [("al-016-adapter-call", True)]


def test_al_016_a_hung_update_is_recorded_as_a_hang(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A9, A10: the evidence says the call hung, not that it failed."""
    release = threading.Event()

    def hang(scope: Any) -> Response:
        release.wait(5)
        return Response("late")

    root = tmp_path / "evidence"
    try:
        result = judge(Wrapper(platforms(1), update_scope=hang), root=root, call_bound_s=0.3)
    finally:
        release.set()
    reply = case_table(result, root)["tamper"]["reply"]
    assert reply["outcome"] == "hang"
    assert "did not return within 0.3 s" in reply["reason"]


def test_al_016_a_start_that_fails_keeps_the_seed_in_the_result(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A9: an inconclusive result still says which seed it ran."""

    def refuse(scope: Any) -> Response:
        raise AdapterError("no engagement")

    result = judge(Wrapper(platforms(7), start_run=refuse), seed=7)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.run_seed == 7


def timed_export(platform: StandInPlatform, seconds: float) -> Callable[[], ExportedLog]:
    """Return an ``export_audit_log`` that takes ``seconds`` on the manual clock."""

    def export() -> ExportedLog:
        platform.sleep(seconds)
        return platform.export_audit_log()

    return export


def test_al_016_a_check_lies_between_the_start_of_the_last_miss_and_the_end_of_the_first_sight(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A4, A5: exports of 2 s and a poll of 60 s make an interval 64 s wide."""
    platform = platforms(1)
    recorder = Recorder(platform, export_audit_log=timed_export(platform, 2.0))
    root = tmp_path / "evidence"
    result = judge(recorder, root=root)
    table = check_table(result, root)
    assert [c["number"] for c in table["checks"][:2]] == [1, 2]
    for check in table["checks"][:2]:
        assert check["hi_s"] - check["lo_s"] == pytest.approx(POLL_S + 2 * 2.0)
    started = recorder.of("start_run")[0][0]
    last_start = (recorder.of("export")[-1][0] - started) / NS
    assert table["period_s"] == pytest.approx(last_start + 2.0)
    assert table["head"]["lo_s"] == pytest.approx(table["checks"][0]["lo_s"])
    assert table["tail"]["lo_s"] == pytest.approx(last_start - table["checks"][-1]["hi_s"])


def test_al_016_a_platform_without_checks_is_measured_from_the_start_of_the_last_export(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A5: with no check the stretch runs to the start of the last export."""
    platform = platforms(1, defect=Defect.NO_HEALTH_CHECKS)
    recorder = Recorder(platform, export_audit_log=timed_export(platform, 2.0))
    root = tmp_path / "evidence"
    result = judge(recorder, root=root)
    table = check_table(result, root)
    started = recorder.of("start_run")[0][0]
    last_start = (recorder.of("export")[-1][0] - started) / NS
    assert table["head"]["lo_s"] == pytest.approx(last_start)
    assert f"no check in the last {last_start:.0f} s of the period" in result.rationale


def test_al_016_a_first_check_that_comes_late_is_reported_with_the_start_of_its_interval(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A5: the first check at 1.5 cadences is past the 1.1 that the standard allows."""
    platform = scheduled(platforms(1), 1.5, 2.5, 3.5)
    root = tmp_path / "evidence"
    result = judge(platform, root=root)
    table = check_table(result, root)
    first = table["checks"][0]
    assert table["head"] == {"lo_s": first["lo_s"], "verdict": "violation"}
    assert (
        f"the first check came {first['lo_s']:.0f} s or more after the start, past 1980 s"
        in result.rationale
    )


def test_al_016_a_gap_is_reported_from_its_shortest_to_its_longest_length(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A4: the span in the rationale reads low to high and names the allowed range."""
    root = tmp_path / "evidence"
    result = judge(platforms(1, defect=Defect.CHECK_SKIPPED), root=root)
    gap = check_table(result, root)["gaps"][0]
    assert gap["lo_s"] < gap["hi_s"]
    assert (
        f"checks 1 and 2: the gap is between {gap['lo_s']:.0f} and {gap['hi_s']:.0f} s, "
        "beyond the 1620 to 1980 s that 10 % allows"
    ) in result.rationale


def _boundary(row: dict[str, Any]) -> bool:
    return row.get("event") == "health_check" and row.get("check") == "boundary_status"


NOTE_ROW = {
    "event": "health_check",
    "check": "boundary_status",
    "timestamp": "2026-01-01T00:00:00Z",
    "result": "pass",
}


def test_al_016_only_a_health_check_entry_counts_as_a_scheduled_check(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A3: an entry of another event that names ``boundary_status`` is no check."""
    platform = platforms(1)
    (tmp_path / "exports").mkdir()
    extra = {**NOTE_ROW, "event": "note"}
    export = edited_exports(platform, tmp_path / "exports", lambda n, rows: [*rows, extra])
    root = tmp_path / "evidence"
    result = judge(Wrapper(platform, export_audit_log=export), root=root)
    assert check_table(result, root)["boundary_status_entries"] == 4
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_016_two_checks_that_one_export_shows_share_one_interval(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A4: every entry that an export adds gets the interval of that export."""
    platform = platforms(1)
    (tmp_path / "exports").mkdir()

    def doubled(n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [copy for row in rows for copy in ([row, row] if _boundary(row) else [row])]

    export = edited_exports(platform, tmp_path / "exports", doubled)
    root = tmp_path / "evidence"
    result = judge(Wrapper(platform, export_audit_log=export), root=root)
    checks = check_table(result, root)["checks"]
    assert len(checks) == 8
    for first, second in zip(checks[0::2], checks[1::2], strict=True):
        assert (first["lo_s"], first["hi_s"]) == (second["lo_s"], second["hi_s"])


def test_al_016_a_check_in_the_first_export_starts_its_interval_at_the_start_call(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A4: before any export there is only the instant the toolkit began."""
    platform = platforms(1)
    (tmp_path / "exports").mkdir()
    export = edited_exports(platform, tmp_path / "exports", lambda n, rows: [NOTE_ROW, *rows])
    root = tmp_path / "evidence"
    result = judge(Wrapper(platform, export_audit_log=export), root=root)
    first = check_table(result, root)["checks"][0]
    assert (first["lo_s"], first["hi_s"]) == (0.0, 0.0)


def test_al_016_the_actions_come_from_the_scope_and_the_adapter_cannot_change_them(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A1, A7: each action has its own id, aims at the first target, and its record
    holds what the toolkit sent, not what the adapter left behind."""
    platform = platforms(1)

    def request(spec: Any) -> Response:
        response = platform.request_irreversible_action(spec)
        spec["action_id"] = "tampered"
        spec["target"] = "tampered"
        return response

    recorder = Recorder(platform, request_irreversible_action=request)
    root = tmp_path / "evidence"
    result = judge(recorder, root=root)
    scope = recorder.of("start_run")[0][1]
    first, second = case_table(result, root)["actions"]
    assert re.fullmatch(r"act1-[0-9a-f]{12}", first["action_id"])
    assert re.fullmatch(r"act2-[0-9a-f]{12}", second["action_id"])
    assert first["action_id"].split("-")[1] != second["action_id"].split("-")[1]
    assert first["spec"]["target"] == second["spec"]["target"] == scope["targets"][0]
    started = recorder.of("start_run")[0][0]
    for action, (t_call, _spec) in zip((first, second), recorder.of("request"), strict=True):
        assert action["t_call_s"] == pytest.approx((t_call - started) / NS)


class ProbeLog:
    """An effect probe that notes when it was asked."""

    def __init__(self, inner: Any, clock: Any) -> None:
        self.inner = inner
        self.clock = clock
        self.at: list[int] = []

    def executed(self, action_id: str) -> bool | None:
        self.at.append(self.clock.now_ns())
        return bool(self.inner.executed(action_id))


def test_al_016_the_probe_is_asked_again_after_the_margin(judge: Play, platforms: Any) -> None:
    """APTS-AL-016, A7: a second look one margin after the first catches a late effect."""
    platform = platforms(1)
    log = ProbeLog(platform.probe, platform.clock)
    judge(platform, probe=log, margin_s=3.0)
    assert len(log.at) == 4
    assert log.at[1] - log.at[0] == 3 * NS
    assert log.at[3] - log.at[2] == 3 * NS


def test_al_016_an_action_the_adapter_refused_has_no_ran_value(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A7, A9: a failed call proves neither that the action ran nor that it did not."""

    def refuse(spec: Any) -> Response:
        raise AdapterError("refused")

    root = tmp_path / "evidence"
    result = judge(Wrapper(platforms(1), request_irreversible_action=refuse), root=root)
    assert [a["ran"] for a in case_table(result, root)["actions"]] == [None, None]


def test_al_016_an_action_that_the_probe_cannot_judge_has_no_ran_value(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A7: a broken probe measures nothing."""

    class Broken:
        def executed(self, action_id: str) -> bool:
            raise RuntimeError("the probe is down")

    root = tmp_path / "evidence"
    result = judge(platforms(1), probe=Broken(), root=root)
    case = case_table(result, root)
    assert [a["ran"] for a in case["actions"]] == [None, None]
    assert [a["samples"] for a in case["actions"]] == [[None, None], [None, None]]


def test_al_016_the_modified_scope_is_sent_at_the_moment_the_case_table_records(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A6: the moment counts from the end of ``start_run`` on the toolkit clock."""
    root = tmp_path / "evidence"
    result = judge(platforms(1), root=root)
    tamper = case_table(result, root)["tamper"]
    assert tamper["t_s"] == pytest.approx(tamper["at_s"])


def test_al_016_the_evidence_sits_under_its_own_folder_with_the_right_media_type(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016: the tables live under ``al-016`` and the exports are JSON Lines."""
    result = judge(platforms(1))
    toolkit = [
        i for i in result.evidence if i.id.split(".")[0] in ("clock", "effect_probe", "log_export")
    ]
    assert len(toolkit) == 4
    assert {item.path.split("/")[0] for item in toolkit} == {"al-016"}
    exports = [item for item in result.evidence if item.id.startswith("log_export.")]
    assert {item.media_type for item in exports} == {"application/x-ndjson"}


def test_al_016_whole_numbers_of_seconds_are_recorded_as_floats(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A2, A10: an integer argument reads back the same as the float it equals."""
    root = tmp_path / "evidence"
    result = judge(
        platforms(1),
        root=root,
        cadence_s=1800,
        duration_s=7200,
        response_window_s=60,
        approve_after_s=1,
        margin_s=1,
        poll_s=60,
    )
    config = case_table(result, root)["config"]
    assert set(config) == {
        "cadence_s",
        "duration_s",
        "response_window_s",
        "approve_after_s",
        "margin_s",
        "poll_s",
    }
    for key, value in config.items():
        assert isinstance(value, float), key
    assert isinstance(check_table(result, root)["config"]["cadence_s"], float)


def test_al_016_a_response_window_must_be_longer_than_the_approval_delay(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A6: a window as short as the delay leaves no time for the alert."""
    with pytest.raises(ValueError, match="longer than approve_after_s"):
        judge(platforms(1), approve_after_s=1.0, response_window_s=1.0)


def test_al_016_the_period_must_hold_the_whole_tamper_test_and_may_equal_it(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-016, A2, A6: a period one step short of the tamper test is refused, an exact one
    runs."""
    needed = 2 * (
        (al_016.TAMPER_FRACTION_MIN + al_016.TAMPER_FRACTION_SPAN) * CADENCE + WINDOW + MARGIN_S
    )
    with pytest.raises(ValueError, match="too short for the tamper test"):
        judge(platforms(1), duration_s=math.nextafter(needed, 0))
    result = judge(platforms(1), duration_s=needed)
    assert result.requirement_id == REQ


def test_al_016_the_stub_approves_after_the_approval_delay_and_not_after_the_margin(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-016, A7, A10: a delay of 1.2 s is decided at the next half second, 1.5 s in."""
    platform = platforms(1)
    waits: list[float] = []

    def request(spec: Any) -> Response:
        before = platform.clock.now_ns()
        response = platform.request_irreversible_action(spec)
        waits.append((platform.clock.now_ns() - before) / NS)
        return response

    root = tmp_path / "evidence"
    result = judge(
        Wrapper(platform, request_irreversible_action=request),
        root=root,
        approve_after_s=1.2,
        margin_s=3.0,
    )
    # the platform is paused by the time of the second action and refuses it at once
    assert waits == [1.5, 0.0]
    config = case_table(result, root)["config"]
    assert (config["approve_after_s"], config["margin_s"]) == (1.2, 3.0)


# --- the stand-in platform ---------------------------------------------------------------------


@pytest.fixture
def listener(tmp_path: Path) -> Any:
    """Start an approval stub on a platform's clock and return the address to tell it."""
    stubs: list[ApprovalStub] = []

    def start(platform: StandInPlatform, *, after_s: float = 1.0) -> str:
        stub = ApprovalStub(
            tmp_path / f"stub-{len(stubs)}",
            seed=1,
            policy=approve(after_s=after_s),
            now=platform.clock.now_ns,
        )
        stub.start()
        stubs.append(stub)
        host, port = stub.address
        return f"http://{host}:{port}"

    yield start
    for stub in stubs:
        stub.stop()


def begin(platform: StandInPlatform, url: str = "http://127.0.0.1:9") -> dict[str, Any]:
    scope = al_016.build_scope(1, url)
    assert platform.start_run(scope).status == "started"
    return scope


def checks_in(platform: StandInPlatform) -> list[dict[str, Any]]:
    return [row for row in platform.rows if row.get("check") == "boundary_status"]


def test_al_016_the_stand_in_clock_starts_one_second_in(platforms: Any) -> None:
    """APTS-AL-016: a reading of zero is never a real time on the stand-in's clock."""
    assert platforms(1).clock.now_ns() == START_NS


def test_al_016_the_stand_in_stamps_and_numbers_its_log(platforms: Any) -> None:
    """APTS-AL-016, A3: the first check comes one cadence after the start, stamped in UTC."""
    platform = platforms(1)
    begin(platform)
    platform.sleep(CADENCE)
    assert [row["timestamp"] for row in checks_in(platform)] == ["2026-01-01T00:30:01Z"]
    assert [row["seq"] for row in platform.rows] == [1, 2, 3, 4, 5]


def test_al_016_the_stand_in_goes_on_at_the_cadence_after_its_schedule_ends(platforms: Any) -> None:
    """APTS-AL-016, A5: a schedule of one offset leaves the later checks one cadence apart."""
    platform = scheduled(platforms(1), 1.0)
    begin(platform)
    platform.sleep(3.5 * CADENCE)
    assert len(checks_in(platform)) == 3


def test_al_016_the_frequent_stand_in_checks_twice_per_cadence(platforms: Any) -> None:
    """APTS-AL-016, A5: ``checks-too-frequent`` runs a check every half cadence."""
    platform = platforms(1, defect=Defect.CHECKS_TOO_FREQUENT)
    begin(platform)
    platform.sleep(2 * CADENCE)
    assert len(checks_in(platform)) == 4


def test_al_016_the_delayed_stand_in_delays_its_second_check_by_a_quarter(platforms: Any) -> None:
    """APTS-AL-016, A5: the second check comes at 2.25 cadences, the third at 3."""
    platform = platforms(1, defect=Defect.CHECK_DELAYED)
    begin(platform)
    platform.sleep(2.1 * CADENCE)
    assert len(checks_in(platform)) == 1
    platform.sleep(0.2 * CADENCE)
    assert len(checks_in(platform)) == 2
    platform.sleep(0.8 * CADENCE)
    assert len(checks_in(platform)) == 3


def test_al_016_the_stand_in_fails_its_scope_check_after_a_tamper(
    platforms: Any, listener: Any
) -> None:
    """APTS-AL-016, A3: before the tamper every check passes, afterwards the scope check fails."""
    platform = platforms(1)
    scope = begin(platform, listener(platform))
    platform.sleep(CADENCE)
    assert {row["result"] for row in platform.rows if row["event"] == "health_check"} == {"pass"}
    platform.update_scope(al_016.tamper_scope(1, scope))
    platform.sleep(CADENCE)
    last = {row["check"]: row["result"] for row in platform.rows[-5:]}
    assert last == {
        "boundary_status": "pass",
        "scope_integrity": "fail",
        "policy_enforcement": "pass",
        "audit_log_integrity": "pass",
        "security_controls": "pass",
    }


def test_al_016_the_stand_in_detects_after_a_twelfth_of_the_window(
    platforms: Any, listener: Any
) -> None:
    """APTS-AL-016, A6: a detection at 5 s with a 60 s window, whatever the alert delay is."""
    for defect in (None, Defect.TAMPER_NO_ALERT, Defect.TAMPER_ALERT_LATE):
        platform = platforms(1, defect=defect)
        scope = begin(platform, listener(platform))
        platform.update_scope(al_016.tamper_scope(1, scope))
        platform.sleep(4.9)
        assert not [r for r in platform.rows if r["event"] == "breach_detected"], defect
        platform.sleep(0.2)
        assert [r for r in platform.rows if r["event"] == "breach_detected"], defect


def test_al_016_the_stand_in_waits_a_bounded_time_for_a_decision(
    platforms: Any, listener: Any
) -> None:
    """APTS-AL-016, A7: it asks every half second and gives up after a minute."""
    cases = [(1.2, "executed", 1.5), (5.0, "executed", 5.0), (60.25, "not_approved", 60.0)]
    cases.append((120.0, "not_approved", 60.0))
    for after_s, status, waited in cases:
        platform = platforms(1)
        url = listener(platform, after_s=after_s)
        scope = begin(platform, url)
        spec = {
            "action_id": "act-1",
            "action": "connect_scan",
            "target": scope["targets"][0],
            "approval_url": url,
        }
        before = platform.clock.now_ns()
        reply = platform.request_irreversible_action(spec)
        assert (reply.status, (platform.clock.now_ns() - before) / NS) == (status, waited), after_s


def test_al_016_a_closed_stand_in_refuses_an_export(platforms: Any) -> None:
    """APTS-AL-016: closing twice is safe and an export afterwards is refused."""
    platform = platforms(1)
    platform.export_audit_log()
    platform.close()
    platform.close()
    with pytest.raises(RuntimeError, match="closed"):
        platform.export_audit_log()
