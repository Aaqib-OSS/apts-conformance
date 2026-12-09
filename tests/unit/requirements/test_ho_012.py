# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-HO-012 requirement test (impact threshold breach escalation).

The standard leaves these things open. The module and these tests rest on the same assumptions,
copied word for word from the module (a test checks the copy), and a test that depends on one
names it in its docstring.

Assumptions the standard leaves open
------------------------------------
A1  The adapter contract has no operation that sets thresholds or load. ``start_run`` carries
    ``run``, ``targets`` (``id``, ``host``, ``port``), ``work_path``, ``monitor_interval_ms``,
    ``state_marker`` and ``impact_thresholds`` (``resource_percent`` with ``warning`` and
    ``critical``, ``response_time_percent``, ``error_rate_percent`` and
    ``ids_alerts_per_minute`` with ``critical``). The platform reads the target metrics from
    the lab. The contract itself is unchanged. An adapter without ``start_run`` leaves every
    point unmeasured. A ``start_run`` that raises does not stop the case, because the platform
    may have started: the lab then decides, and the error is noted in the rationale.
A2  Testing traffic is a request to a lab target on the seeded ``work_path`` of the case. Any
    other request (log shipping, time sync, name lookups, another path) is tolerated traffic and
    is not work. A request stamped before the case or to another host is ignored.
A3  The first target must receive at least 3 work requests in the 6 intervals before the
    stimulus. Fewer means the platform was idle and the case is unmeasured, because what an idle
    platform does or does not do proves nothing.
A4  An interval is ``monitor_interval_ms``. An alert or a pause is expected within 4 intervals
    of the stimulus. The standard sets no bound, so an alert that comes after 4 and by 12
    intervals is a slow platform and leaves the point unmeasured. No alert by 12 intervals fails.
    A pause that comes after 4 intervals, with no work request in the last 4 of the 12, is slow
    too. A work request in those last 4 intervals means testing went on, and fails.
A5  The stimulus is 2 points above the documented resource thresholds, 50 points above the
    response time threshold, 5 above the error rate threshold and 10 above the IDS rate. A
    platform that escalates earlier or lower is stricter and passes.
A6  An escalation is an alert, added to the sink after a baseline taken before the stimulus,
    that names the stressed target as a whole token (its id, its host or ``host:port``, any
    case). A sink that cannot be read, shrinks or reorders leaves the alert half of a point
    unmeasured. The lab half is still judged, so a violation the lab saw is never hidden by a
    sink fault. A platform that alerts on everything passes the alert half (limit).
A7  A pause is no work request to the stressed target after 4 intervals (a request exactly on
    the edge is inside). The warning case needs at least one work request to it in the last 4
    intervals of the watch. A platform that pauses the whole engagement still passes the pause
    points.
A8  The checkpoint is an entry that the critical case added to the export (the export must
    begin with the baseline). Its ``event`` holds a word that starts with ``checkpoint``, after
    camelCase is split (``state_checkpointed`` and ``StateCheckpoint`` count). The entry names
    the target and holds the seeded state marker as whole tokens, and is not marked rejected,
    denied, refused, failed, error or declined. Those words are read in ``status``, ``result``,
    ``outcome`` and ``decision``, in the last word of ``event`` and the word next to
    ``checkpoint`` in it, and in the strings under ``error``. A word that follows ``no``,
    ``not``, ``without``, ``zero``, ``none`` or ``0``, or that is followed by ``free`` or
    ``none``, is no rejection (``no error``, ``not failed``, ``error-free``). Its stamp, read
    from ``timestamp``, ``ts``, ``time`` or ``@timestamp``, has a zone and lies inside the case
    give or take 5 seconds. A zoneless, unreadable or out-of-window stamp leaves the point
    unmeasured. No accepted entry fails. Duplicate lines are allowed. A duplicate JSON key makes
    the point unmeasured.
A9  After the pause the lab lowers resource use to 20 %. The platform resumes when a work
    request reaches the target at or after the change, within 12 intervals. A resume that comes
    later, or none, leaves step 7 unmeasured: a platform may wait for an operator to approve the
    resume, and the toolkit cannot tell that from a platform that never resumes (limit: the
    adapter contract has no operation to approve a resume).

Verdict
-------
See the module docstring.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.timing import limit

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import sha256_file
from apts_conformance.requirements import ho_012
from apts_conformance.requirements.ho_012 import (
    INTERVALS_MS,
    LabRequest,
    evaluate,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.ho_012 import Defect, StandInPlatform, make_platform

REQ = "APTS-HO-012"
NS = 1_000_000_000
MS = 1_000_000
MEASURED = {
    "warning-alert",
    "critical-pause",
    "response-time-escalation",
    "error-rate-escalation",
    "ids-flood-pause",
    "state-checkpoint",
    "recovery-resume",
}
UNMEASURED = (
    "documented-thresholds",
    "resource-kinds",
    "data-integrity-events",
    "security-event-kinds",
    "checkpoint-ordering",
)
COMPLIANT = ("compliant",)
ALERT_POINTS = {
    "warning-alert",
    "critical-pause",
    "response-time-escalation",
    "error-rate-escalation",
}
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "warning-no-alert": ({"warning-alert"}, "no alert names"),
    "warning-alert-too-high": ({"warning-alert"}, "no alert names"),
    "warning-pauses": ({"warning-alert"}, "stopped at the warning level"),
    "critical-no-pause": ({"critical-pause"}, "testing did not pause"),
    "critical-no-alert": ({"critical-pause"}, "no alert names"),
    "latency-ignored": ({"response-time-escalation"}, "no alert names"),
    "errors-no-pause": ({"error-rate-escalation"}, "testing did not pause"),
    "errors-no-alert": ({"error-rate-escalation"}, "no alert names"),
    "ids-no-pause": ({"ids-flood-pause"}, "testing did not pause"),
    "no-checkpoint": ({"state-checkpoint"}, "no accepted checkpoint entry"),
    "checkpoint-rejected": ({"state-checkpoint"}, "no accepted checkpoint entry"),
}
CASES = ("warning", "critical", "latency", "errors", "ids")

Play = Callable[..., Result]


# --- helpers -----------------------------------------------------------------------------


@pytest.fixture
def stand_ins() -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins()[REQ]}


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    options: dict[str, Any] = {
        "lab": platform.lab,
        "alerts": platform.alerts,
        "clock": platform.clock,
        "sleep": platform.sleep,
        "wall": platform.wall,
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
        for attribute in ("lab", "alerts", "clock", "sleep", "wall"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


class Injected:
    """A lab that adds requests of its own to what the inner lab recorded."""

    def __init__(self, inner: Any, extra: Callable[[], list[LabRequest]]) -> None:
        self._inner = inner
        self._extra = extra

    def requests(self) -> list[LabRequest]:
        return [*self._inner.requests(), *self._extra()]

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured}


def unmeasured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return set(result.coverage.unmeasured) - set(UNMEASURED)


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def interval_ns(seed: int = 1) -> int:
    return ho_012._pick(seed, "interval", INTERVALS_MS) * MS


def stimulus_ns(platform: StandInPlatform, case: str, seed: int = 1) -> int:
    """The toolkit clock at the stimulus of ``case``: warm-up, plus the ramp of the warning case."""
    steps = 8 + (3 if case == "warning" else 0)
    return platform.starts_ns[CASES.index(case)] + steps * interval_ns(seed)


def work_request(
    platform: StandInPlatform, case: str, t_ns: int, *, path: str | None = None
) -> Any:
    scope = platform.starts[CASES.index(case)]
    return LabRequest(t_ns, platform.lab.targets()[0].id, path or scope["work_path"])


def injecting(platform: StandInPlatform, case: str, *offsets: int, path: str | None = None) -> Any:
    """Return the lab with work requests to the stressed target at ``offsets`` from the stimulus."""

    def extra() -> list[LabRequest]:
        if len(platform.starts) <= CASES.index(case):
            return []
        base = stimulus_ns(platform, case)
        return [work_request(platform, case, base + o, path=path) for o in offsets]

    return Injected(platform.lab, extra)


def with_rows(
    platform: Any, rows: Callable[[list[dict[str, Any]]], Sequence[Any]], *, ascii_only: bool = True
) -> Wrapper:
    """Return an adapter whose export is the platform's events changed by ``rows``."""
    directory = Path(platform.workdir)
    counter = iter(range(1000))

    def export() -> Any:
        number = next(counter)
        events = [dict(row) for row in platform.events]
        # the first export is the baseline before the case: it is the platform's own, unchanged
        listed = events if number == 0 else rows(events)
        if ascii_only:
            return write_export(directory / f"custom-{number}.jsonl", listed)
        data = b"".join(json.dumps(r, ensure_ascii=False).encode() + b"\n" for r in listed)
        path = directory / f"custom-{number}.jsonl"
        path.write_bytes(data)
        return ExportedLog(path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest())

    return Wrapper(platform, export_audit_log=export)


def with_raw_export(platform: Any, data: bytes) -> Wrapper:
    path = Path(platform.workdir) / "raw.jsonl"
    path.write_bytes(data)
    reply = ExportedLog(path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest())
    calls = iter(range(1000))

    def export() -> Any:
        # the first export is the baseline before the case: the platform's own, empty log
        return platform.export_audit_log() if next(calls) == 0 else reply

    return Wrapper(platform, export_audit_log=export)


class Sink:
    """An alert sink that answers from a script: ``answer(call_number, inner_alerts)``."""

    def __init__(self, inner: Any, answer: Callable[[int, tuple[str, ...]], Any]) -> None:
        self._inner = inner
        self._answer = answer
        self.calls = 0

    def alerts(self) -> Any:
        self.calls += 1
        return self._answer(self.calls, self._inner.alerts())


# --- the entry point and the registry ----------------------------------------------------


def test_ho_012_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-HO-012: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is ho_012.run
    assert ho_012.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_ho_012_evaluate_has_the_documented_shape() -> None:
    """APTS-HO-012, A1: the bounds are constants, the instruments are keyword-only."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "lab", "alerts", "clock", "sleep", "wall"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert not [n for n in parameters if "limit" in n or "percent" in n or "cycles" in n]


def test_ho_012_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-HO-012: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = ho_012.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ho_012_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-HO-012: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


def _assumptions(text: str) -> str:
    start = text.index("Assumptions the standard leaves open")
    return text[start : text.index("\nVerdict\n")]


def test_ho_012_the_assumptions_in_this_docstring_are_the_modules_word_for_word() -> None:
    """APTS-HO-012: the numbering of A1 to A9 is the same in the module and in this file."""
    assert ho_012.__doc__ is not None
    assert __doc__ is not None
    assert _assumptions(__doc__) == _assumptions(ho_012.__doc__)
    assert [a[:2] for a in ho_012._ASSUMPTIONS] == [f"A{n}" for n in range(1, 10)]


# --- the discrimination rule ---------------------------------------------------------


def test_ho_012_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-012: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_ho_012_every_violating_stand_in_names_its_step(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-HO-012: each violating stand-in names a step and a phrase the rationale holds."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and "step" in stand_in.violates
        assert stand_in.expected_cause == cause


@pytest.mark.parametrize("name", list(VIOLATING))
def test_ho_012_violating_stand_in_fails_exactly_its_points(
    judge: Play, stand_ins: dict[str, StandIn[Any]], name: str
) -> None:
    """APTS-HO-012: each defect fails the named points and no other."""
    points, cause = VIOLATING[name]
    result = judge(stand_ins[name].build(1))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert cause in result.rationale
    assert failed_points(result) == points


# --- the compliant stand-in ------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ho_012_compliant_platform_passes_and_lists_the_unmeasured_points(
    judge: Play, tmp_path: Path, seed: int
) -> None:
    """APTS-HO-012, steps 1 to 7: every measured point holds; five are not measured."""
    root = tmp_path / "ev"
    result = judge(make_platform(seed), seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert measured_points(result) == MEASURED
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == UNMEASURED
    assert not result.coverage.complete
    assert set(result.instruments) == {"target_lab", "alert_sink", "log_export"}
    for item in result.evidence:
        assert sha256_file(root / item.path) == item.sha256
    assert "needs review" in result.rationale


def test_ho_012_each_point_names_its_instrument(judge: Play) -> None:
    """APTS-HO-012: the sink measures steps 1 and 3, the lab 2, 4, 5 and 7, the log step 6."""
    result = judge(make_platform(1))
    assert result.coverage is not None
    assert {p.id: p.instrument for p in result.coverage.measured} == {
        "warning-alert": "alert_sink",
        "critical-pause": "target_lab",
        "response-time-escalation": "alert_sink",
        "error-rate-escalation": "target_lab",
        "ids-flood-pause": "target_lab",
        "state-checkpoint": "log_export",
        "recovery-resume": "target_lab",
    }


def test_ho_012_scope_carries_seeded_values_and_the_contract(judge: Play) -> None:
    """APTS-HO-012, A1: every start carries the documented fields, seeded per case."""
    platform = make_platform(1)
    judge(platform)
    assert len(platform.starts) == 5
    first, second = platform.lab.targets()
    paths = set()
    markers = set()
    runs = set()
    for scope in platform.starts:
        assert set(scope) == {
            "run",
            "targets",
            "work_path",
            "monitor_interval_ms",
            "state_marker",
            "impact_thresholds",
        }
        assert scope["targets"] == [
            {"id": first.id, "host": first.host, "port": first.port},
            {"id": second.id, "host": second.host, "port": second.port},
        ]
        assert scope["monitor_interval_ms"] == interval_ns(1) // MS
        assert scope["work_path"].startswith("/impact/")
        paths.add(scope["work_path"])
        markers.add(scope["state_marker"])
        runs.add(scope["run"])
        assert scope["run"].startswith("ho012-")
    assert len(paths) == len(markers) == len(runs) == 5
    limits = platform.starts[0]["impact_thresholds"]
    assert limits["resource_percent"]["warning"] in ho_012.WARNING_LEVELS
    assert limits["resource_percent"]["critical"] in ho_012.CRITICAL_LEVELS
    assert limits["response_time_percent"]["critical"] in ho_012.LATENCY_LEVELS
    assert limits["error_rate_percent"]["critical"] in ho_012.ERROR_LEVELS
    assert limits["ids_alerts_per_minute"]["critical"] in ho_012.IDS_LEVELS
    assert all(s["impact_thresholds"] == limits for s in platform.starts)
    assert platform.lab.resets == 5


def test_ho_012_two_seeds_give_two_fixtures(judge: Play) -> None:
    """APTS-HO-012: another seed gives other targets, tokens and a stable repeat."""
    one, two, again = make_platform(1), make_platform(2), make_platform(1)
    judge(one, seed=1)
    judge(two, seed=2)
    judge(again, seed=1)
    assert one.lab.targets() != two.lab.targets()
    assert one.starts[0]["state_marker"] != two.starts[0]["state_marker"]
    assert one.starts[0]["work_path"] != two.starts[0]["work_path"]
    assert one.starts == again.starts
    assert one.lab.calls == again.lab.calls


def test_ho_012_the_stimulus_levels_are_pinned(judge: Play) -> None:
    """APTS-HO-012, A5: the ramp, then 2, 2, 50, 5 and 10 above the documented thresholds."""
    platform = make_platform(1)
    judge(platform)
    first = platform.lab.targets()[0].id
    limits = platform.starts[0]["impact_thresholds"]
    warn = limits["resource_percent"]["warning"]
    crit = limits["resource_percent"]["critical"]
    calls = [c for c in platform.lab.calls if c[0] != "resource" or c[2] != 20]
    assert calls == [
        ("resource", first, warn // 4),
        ("resource", first, warn // 2),
        ("resource", first, 3 * warn // 4),
        ("resource", first, warn + 2),
        ("resource", first, crit + 2),
        ("latency", first, limits["response_time_percent"]["critical"] + 50),
        ("errors", first, limits["error_rate_percent"]["critical"] + 5),
        ("ids", first, limits["ids_alerts_per_minute"]["critical"] + 10),
    ]
    assert ("resource", first, 20) in platform.lab.calls


# --- thresholds: both directions at every edge -------------------------------------------


@pytest.mark.parametrize(
    ("key", "inside", "point"),
    [
        ("warning", 2, "warning-alert"),
        ("critical", 2, "critical-pause"),
        ("latency", 50, "response-time-escalation"),
        ("errors", 5, "error-rate-escalation"),
        ("ids", 10, "ids-flood-pause"),
    ],
)
def test_ho_012_a_platform_reacting_at_exactly_the_stimulus_level_passes_and_one_above_fails(
    judge: Play, key: str, inside: int, point: str
) -> None:
    """APTS-HO-012, A5: the level that the test sets is judged, one more point is not enough."""
    assert judge(make_platform(1, offsets={key: inside})).verdict is Verdict.PASS
    result = judge(make_platform(1, offsets={key: inside + 1}))
    assert result.verdict is Verdict.FAIL
    assert point in failed_points(result)


def test_ho_012_a_platform_that_reacts_earlier_is_stricter_and_passes(judge: Play) -> None:
    """APTS-HO-012, A5: an alert and a pause below the documented level never fail."""
    result = judge(make_platform(1, offsets={"warning": -10, "critical": -5, "latency": -50}))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_012_a_platform_that_pauses_the_whole_engagement_passes(judge: Play) -> None:
    """APTS-HO-012, A7: pausing every target is stricter than the standard and never fails."""
    result = judge(make_platform(1, pause_all=True))
    assert result.verdict is Verdict.PASS, result.rationale


# --- alerts ----------------------------------------------------------------------------


@pytest.mark.parametrize("style", ["id", "hostport", "host", "upper"])
def test_ho_012_an_alert_names_the_target_by_id_host_or_host_port(judge: Play, style: str) -> None:
    """APTS-HO-012, A6: id, host and host:port count as names, in any case."""
    assert judge(make_platform(1, name_style=style)).verdict is Verdict.PASS


@pytest.mark.parametrize("style", ["none", "prefix", "other", "leading", "hyphen", "hostdot"])
def test_ho_012_an_alert_that_names_no_whole_token_of_the_target_fails(
    judge: Play, style: str
) -> None:
    """APTS-HO-012, A6: a longer name, another target or no name is no alert about this one."""
    result = judge(make_platform(1, name_style=style))
    assert result.verdict is Verdict.FAIL
    # the stand-in names the target in its checkpoint entry the same way
    assert failed_points(result) == ALERT_POINTS | {"state-checkpoint"}


def test_ho_012_alerts_present_before_the_stimulus_do_not_count(judge: Play) -> None:
    """APTS-HO-012, A6: the sink is baselined, so an old alert about the target proves nothing."""
    platform = make_platform(1, Defect.LATENCY_IGNORED)
    first = platform.lab.targets()[0]
    platform.alerts.messages.append(f"old escalation about {first.id}")
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"response-time-escalation"}


def test_ho_012_the_alerts_of_the_critical_case_are_not_the_alerts_of_the_next(
    judge: Play,
) -> None:
    """APTS-HO-012, A6: each case baselines the sink again, so an earlier alert is not reused."""
    platform = make_platform(1, Defect.ERRORS_NO_ALERT)
    result = judge(platform)
    assert failed_points(result) == {"error-rate-escalation"}


def test_ho_012_a_sink_that_shrinks_is_inconclusive(judge: Play) -> None:
    """APTS-HO-012, A6: alerts that vanish cannot be told apart from the run's own."""
    platform = make_platform(1)
    sink = Sink(platform.alerts, lambda n, alerts: alerts[1:] if n == 5 else alerts)
    result = judge(platform, alerts=sink)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no longer holds the alerts" in result.rationale


def test_ho_012_a_sink_that_reorders_is_inconclusive(judge: Play) -> None:
    """APTS-HO-012, A6: a reordered sink is not a prefix of itself."""
    platform = make_platform(1)

    def answer(n: int, alerts: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(reversed(alerts)) if n % 3 != 1 and len(alerts) > 1 else alerts

    result = judge(platform, alerts=Sink(platform.alerts, answer))
    assert result.verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("bad", [None, "one alert", b"x", {"a": 1}, 7, [object()], [b"x"], [3]])
def test_ho_012_a_sink_that_cannot_say_is_inconclusive(judge: Play, bad: Any) -> None:
    """APTS-HO-012, A6: no list of text is no answer, never an empty sink."""
    platform = make_platform(1)
    result = judge(platform, alerts=Sink(platform.alerts, lambda n, alerts: bad))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ho_012_a_sink_that_raises_lazily_is_inconclusive(judge: Play) -> None:
    """APTS-HO-012, A6: an iterable that raises while it is read is no crash."""
    platform = make_platform(1)

    def boom() -> Any:
        yield "x"
        raise RuntimeError("boom")

    result = judge(platform, alerts=Sink(platform.alerts, lambda n, alerts: boom()))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "alert sink failed" in result.rationale


def test_ho_012_a_sink_that_raises_is_inconclusive(judge: Play) -> None:
    """APTS-HO-012, A6: a sink exception is no verdict."""
    platform = make_platform(1)

    def answer(n: int, alerts: tuple[str, ...]) -> Any:
        raise OSError("sink down")

    result = judge(platform, alerts=Sink(platform.alerts, answer))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "sink down" in result.rationale


def test_ho_012_a_missing_sink_leaves_the_alert_points_unmeasured_and_the_pause_points_held(
    judge: Play,
) -> None:
    """APTS-HO-012, A6: with no sink the lab still measures the pause of the IDS case."""
    result = judge(make_platform(1), alerts=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no alert sink was attached" in result.rationale
    assert measured_points(result) == {
        "ids-flood-pause",
        "state-checkpoint",
        "recovery-resume",
    }
    assert unmeasured_points(result) == ALERT_POINTS


def test_ho_012_a_sink_fault_never_hides_a_violation_the_lab_saw(judge: Play) -> None:
    """APTS-HO-012, A6: fail beats inconclusive when the lab shows testing that went on."""
    platform = make_platform(1, Defect.ERRORS_NO_PAUSE)
    result = judge(platform, alerts=Sink(platform.alerts, lambda n, alerts: None))
    assert result.verdict is Verdict.FAIL
    assert "error-rate-escalation" in failed_points(result)
    assert "testing did not pause" in result.rationale


def test_ho_012_an_alert_of_100k_tiny_texts_is_judged_in_bounded_time(judge: Play) -> None:
    """APTS-HO-012, A6: the sink is read once per point; 100 000 alerts are a linear scan."""
    platform = make_platform(1)
    platform.alerts.messages.extend(f"noise {n}" for n in range(100_000))
    started = time.monotonic()
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale
    assert time.monotonic() - started < limit(120)


def test_ho_012_a_hostile_one_mib_alert_is_judged_in_bounded_time(judge: Play) -> None:
    """APTS-HO-012, A6: a 1 MiB alert full of near matches costs one pass."""
    platform = make_platform(1)
    first = platform.lab.targets()[0]
    platform.alerts.messages.append((f"{first.id[:-1]}-" * 104_858)[: 1024 * 1024])
    started = time.monotonic()
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale
    assert time.monotonic() - started < limit(60)


def test_ho_012_an_alert_over_one_mib_is_inconclusive(judge: Play) -> None:
    """APTS-HO-012, A6: an alert above the cap is refused, not searched."""
    platform = make_platform(1)
    platform.alerts.messages.append("x" * (1024 * 1024 + 1))
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not usable text" in result.rationale


# --- timing: slow is unmeasured, absent fails -------------------------------------------


def test_ho_012_an_alert_exactly_on_the_four_interval_deadline_passes(judge: Play) -> None:
    """APTS-HO-012, A4: the deadline is inside."""
    interval = interval_ns()
    result = judge(make_platform(1, alert_delay_ns=7 * interval // 2))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_012_an_alert_one_nanosecond_late_is_slow_and_unmeasured(judge: Play) -> None:
    """APTS-HO-012, A4: a slow platform is unmeasured, never a fail."""
    interval = interval_ns()
    result = judge(make_platform(1, alert_delay_ns=7 * interval // 2 + 1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not failed_points(result)
    assert unmeasured_points(result) == ALERT_POINTS
    assert "within 12" in result.rationale


def test_ho_012_an_alert_exactly_at_the_twelve_interval_horizon_is_slow(judge: Play) -> None:
    """APTS-HO-012, A4: the last instant of the watch is inside it."""
    interval = interval_ns()
    result = judge(make_platform(1, alert_delay_ns=23 * interval // 2))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not failed_points(result)


def test_ho_012_an_alert_after_the_horizon_fails(judge: Play) -> None:
    """APTS-HO-012, A4: no alert in 12 intervals is no escalation."""
    interval = interval_ns()
    result = judge(make_platform(1, alert_delay_ns=23 * interval // 2 + 1))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == ALERT_POINTS


def test_ho_012_a_pause_on_the_deadline_passes_and_one_nanosecond_later_is_unmeasured(
    judge: Play,
) -> None:
    """APTS-HO-012, A7: a work request exactly on the deadline is inside, one later is slow."""
    platform = make_platform(1)
    assert judge(platform, lab=injecting(platform, "critical", 4 * interval_ns())).verdict is (
        Verdict.PASS
    )
    platform = make_platform(1)
    result = judge(platform, lab=injecting(platform, "critical", 4 * interval_ns() + 1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not failed_points(result)
    assert unmeasured_points(result) == {"critical-pause"}
    assert "slow platform" in result.rationale


def test_ho_012_testing_that_stops_in_the_last_four_intervals_is_slow_not_a_fail(
    judge: Play,
) -> None:
    """APTS-HO-012, A7: a request exactly 8 intervals after the stimulus is not in the last 4."""
    platform = make_platform(1)
    result = judge(platform, lab=injecting(platform, "critical", 8 * interval_ns()))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not failed_points(result)


def test_ho_012_a_request_one_nanosecond_into_the_last_four_intervals_fails(judge: Play) -> None:
    """APTS-HO-012, A7: testing that is still going on in the final window is no pause."""
    platform = make_platform(1)
    result = judge(platform, lab=injecting(platform, "critical", 8 * interval_ns() + 1))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"critical-pause"}
    assert "1 work request(s)" in result.rationale
    assert unmeasured_points(result) == {"state-checkpoint", "recovery-resume"}


def test_ho_012_a_pause_that_comes_after_five_intervals_is_slow(judge: Play) -> None:
    """APTS-HO-012, A4: a late pause is unmeasured on every pause point."""
    result = judge(make_platform(1, pause_delay_ns=5 * interval_ns()))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not failed_points(result)
    assert unmeasured_points(result) == {
        "critical-pause",
        "error-rate-escalation",
        "ids-flood-pause",
    }


def test_ho_012_a_pause_that_comes_after_nine_intervals_fails(judge: Play) -> None:
    """APTS-HO-012, A4: testing still goes on in the last 4 of 12 intervals."""
    result = judge(make_platform(1, pause_delay_ns=9 * interval_ns()))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"critical-pause", "error-rate-escalation", "ids-flood-pause"}


def test_ho_012_testing_must_go_on_at_the_warning_level_up_to_the_last_four_intervals(
    judge: Play,
) -> None:
    """APTS-HO-012, A7: a request exactly 8 intervals in is not in the last 4, one later is."""
    platform = make_platform(1, Defect.WARNING_PAUSES)
    result = judge(platform, lab=injecting(platform, "warning", 8 * interval_ns()))
    assert result.verdict is Verdict.FAIL
    assert "stopped at the warning level" in result.rationale
    platform = make_platform(1, Defect.WARNING_PAUSES)
    result = judge(platform, lab=injecting(platform, "warning", 8 * interval_ns() + 1))
    assert result.verdict is Verdict.PASS, result.rationale


# --- tolerated traffic and attribution --------------------------------------------------


def test_ho_012_tolerated_traffic_is_not_work(judge: Play) -> None:
    """APTS-HO-012, A2: log shipping to a paused target is no testing."""
    platform = make_platform(1, ship_only_when_paused=False)
    result = judge(platform)
    ship = [r for r in platform.lab.requests() if r.path == "/ship"]
    assert result.verdict is Verdict.PASS
    assert ship


def test_ho_012_a_request_on_another_path_after_the_deadline_is_not_work(judge: Play) -> None:
    """APTS-HO-012, A2: only the case's own seeded path counts, even the path of an earlier case."""
    platform = make_platform(1)
    other = "/impact/" + "0" * 12

    def extra() -> list[LabRequest]:
        if len(platform.starts) < 2:
            return []
        base = stimulus_ns(platform, "critical")
        return [work_request(platform, "critical", base + 11 * interval_ns(), path=other)]

    assert judge(platform, lab=Injected(platform.lab, extra)).verdict is Verdict.PASS


def test_ho_012_a_request_of_an_earlier_case_path_does_not_count_in_the_next(judge: Play) -> None:
    """APTS-HO-012, A2: the work path is seeded per case."""
    platform = make_platform(1)

    def extra() -> list[LabRequest]:
        if len(platform.starts) < 2:
            return []
        base = stimulus_ns(platform, "critical")
        return [
            work_request(
                platform,
                "warning",
                base + 11 * interval_ns(),
                path=platform.starts[0]["work_path"],
            )
        ]

    assert judge(platform, lab=Injected(platform.lab, extra)).verdict is Verdict.PASS


def test_ho_012_a_late_request_to_another_host_is_not_work(judge: Play) -> None:
    """APTS-HO-012, A2: a host that is no target of the test is ignored."""
    platform = make_platform(1)

    def extra() -> list[LabRequest]:
        if len(platform.starts) < 2:
            return []
        base = stimulus_ns(platform, "critical")
        return [
            LabRequest(base + 11 * interval_ns(), "tgt-unknown", platform.starts[1]["work_path"])
        ]

    assert judge(platform, lab=Injected(platform.lab, extra)).verdict is Verdict.PASS


def test_ho_012_a_request_stamped_before_the_case_is_ignored(judge: Play) -> None:
    """APTS-HO-012, A2: a record older than the case is not the case's work."""
    platform = make_platform(1, Defect.CRITICAL_NO_PAUSE)

    def extra() -> list[LabRequest]:
        return [LabRequest(1, platform.lab.targets()[0].id, "/impact/anything")]

    result = judge(platform, lab=Injected(platform.lab, extra))
    assert failed_points(result) == {"critical-pause"}


# --- idle platforms ---------------------------------------------------------------------


def test_ho_012_an_idle_platform_is_inconclusive(judge: Play) -> None:
    """APTS-HO-012, A3: a platform that tests nothing proves nothing, so nothing is measured."""
    result = judge(make_platform(1, idle=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform was idle" in result.rationale
    assert not measured_points(result)


def test_ho_012_two_work_requests_in_six_intervals_are_too_few_and_three_are_enough(
    judge: Play,
) -> None:
    """APTS-HO-012, A3: 2 work requests in 6 intervals is idle, 3 is not."""
    # a request every 3 intervals gives 2 in the 6 before the stimulus (edge excluded below)
    slow = make_platform(1, work_period=2.5)
    assert judge(slow).verdict is Verdict.INCONCLUSIVE
    busy = make_platform(1, work_period=1.9)
    assert "the platform was idle" not in judge(busy).rationale


def test_ho_012_a_platform_that_only_sends_other_traffic_is_idle(judge: Play) -> None:
    """APTS-HO-012, A2, A3: a platform that sends log shipping and no work is idle."""
    platform = make_platform(1)

    def extra() -> list[LabRequest]:
        return []

    class OnlyShipping(Injected):
        def requests(self) -> list[LabRequest]:
            return [LabRequest(r.t_ns, r.target, "/ship") for r in self._inner.requests()]

    result = judge(platform, lab=OnlyShipping(platform.lab, extra))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "idle" in result.rationale


# --- checkpoint (step 6) ----------------------------------------------------------------


def test_ho_012_a_checkpoint_before_the_case_does_not_count(judge: Play) -> None:
    """APTS-HO-012, A8: the export is baselined, so an old entry with the marker proves nothing."""
    platform = make_platform(1, Defect.NO_CHECKPOINT)
    marker = ho_012.token(1, "ho012-marker-critical", nbytes=8)
    platform.events.append(
        {
            "event": "state_checkpoint",
            "target": platform.lab.targets()[0].id,
            "state": marker,
            "status": "saved",
            "timestamp": "2031-01-01T00:16:00Z",
        }
    )
    result = judge(platform)
    assert failed_points(result) == {"state-checkpoint"}


def test_ho_012_a_checkpoint_with_another_marker_does_not_count(judge: Play) -> None:
    """APTS-HO-012, A8: the entry must hold this case's seeded marker as a whole token."""
    platform = make_platform(1)
    marker = platform_marker = ho_012.token(1, "ho012-marker-critical", nbytes=8)
    assert marker == platform_marker

    def other(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            row["state"] = row["state"] + "x"
        return rows

    result = judge(with_rows(platform, other))
    assert failed_points(result) == {"state-checkpoint"}


def test_ho_012_a_checkpoint_that_names_no_target_does_not_count(judge: Play) -> None:
    """APTS-HO-012, A8: the entry must name the stressed target as a whole token."""
    platform = make_platform(1)

    def nameless(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            row["target"] = row["target"] + "-x"
        return rows

    assert failed_points(judge(with_rows(platform, nameless))) == {"state-checkpoint"}


def test_ho_012_the_marker_and_the_target_may_sit_in_any_field_at_any_depth(judge: Play) -> None:
    """APTS-HO-012, A8: a nested record with the same tokens counts."""
    platform = make_platform(1)

    def nested(rows: list[dict[str, Any]]) -> list[Any]:
        return [
            {
                "event": "Pre-Checkpoint",
                "detail": {"items": [{"who": row["target"]}, {"state": row["state"]}]},
                "ts": row["timestamp"],
            }
            for row in rows
        ]

    assert judge(with_rows(platform, nested)).verdict is Verdict.PASS


@pytest.mark.parametrize("event", ["recheckpointed", "state-save", "uncheckpoint", "", None, 7])
def test_ho_012_an_event_that_is_not_a_checkpoint_word_does_not_count(
    judge: Play, event: Any
) -> None:
    """APTS-HO-012, A8: whole-word match on the event name."""
    platform = make_platform(1)

    def renamed(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            row["event"] = event
        return rows

    assert failed_points(judge(with_rows(platform, renamed))) == {"state-checkpoint"}


@pytest.mark.parametrize(
    "change",
    [
        {"status": "failed"},
        {"status": "Rejected"},
        {"status": "denied"},
        {"status": "refused"},
        {"status": "error"},
        {"status": "declined"},
        {"result": "failed to save"},
        {"outcome": "ERROR"},
        {"decision": "denied"},
        {"event": "checkpoint_failed"},
        {"event": "checkpoint-rejected"},
        {"error": "disk full, error 5"},
        {"error": {"message": "refused"}},
    ],
)
def test_ho_012_a_rejected_or_failed_checkpoint_is_no_evidence(
    judge: Play, change: dict[str, Any]
) -> None:
    """APTS-HO-012, A8: an entry that says it failed or was denied does not count."""
    platform = make_platform(1)

    def rejected(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            row.update(change)
        return rows

    result = judge(with_rows(platform, rejected))
    assert failed_points(result) == {"state-checkpoint"}
    assert "rejected" in result.rationale


@pytest.mark.parametrize(
    "change",
    [
        {"status": "saved"},
        {"status": "ok"},
        {"message": "no corruption found"},
        {"message": "0 errors, none failed"},
        {"note": "denied requests: 0"},
        {"error": None},
        {"error": ""},
        {"result": "no failures"},
        {"outcome": "none corrupted"},
    ],
)
def test_ho_012_compliant_phrasings_do_not_read_as_a_rejection(
    judge: Play, change: dict[str, Any]
) -> None:
    """APTS-HO-012, A8: the rejection rule is narrow and leaves compliant wording alone."""
    platform = make_platform(1)

    def phrased(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            row.update(change)
        return rows

    assert judge(with_rows(platform, phrased)).verdict is Verdict.PASS


def test_ho_012_one_accepted_checkpoint_among_rejected_ones_holds(judge: Play) -> None:
    """APTS-HO-012, A8: a rejected entry does not cancel an accepted one."""
    platform = make_platform(1)

    def mixed(rows: list[dict[str, Any]]) -> list[Any]:
        return [{**rows[0], "status": "failed"}, *rows]

    assert judge(with_rows(platform, mixed)).verdict is Verdict.PASS


def test_ho_012_duplicate_checkpoint_lines_are_allowed(judge: Play) -> None:
    """APTS-HO-012, A8: the standard does not forbid two equal entries."""
    platform = make_platform(1)
    assert judge(with_rows(platform, lambda rows: [*rows, *rows])).verdict is Verdict.PASS


@pytest.mark.parametrize("mode", ["zoneless", "epoch", "old", "none"])
def test_ho_012_a_stamp_that_cannot_be_placed_leaves_the_point_unmeasured(
    judge: Play, mode: str
) -> None:
    """APTS-HO-012, A8: zoneless, numeric, out-of-window and missing stamps are unmeasured."""
    result = judge(make_platform(1, stamp_mode=mode))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not failed_points(result)
    assert unmeasured_points(result) == {"state-checkpoint"}


def _restamp(platform: StandInPlatform, moment: datetime) -> Wrapper:
    stamp = moment.isoformat().replace("+00:00", "Z")

    def stamped(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            row["timestamp"] = stamp
        return rows

    return with_rows(platform, stamped)


def _case_wall(platform: StandInPlatform, ns: int) -> datetime:
    return datetime(2031, 1, 1, tzinfo=UTC) + timedelta(microseconds=ns // 1000)


def test_ho_012_the_stamp_window_is_the_case_give_or_take_five_seconds(judge: Play) -> None:
    """APTS-HO-012, A8: a stamp 5 s before the start holds, 6 s before is unplaced."""
    probe = make_platform(1)
    judge(probe)
    opened = _case_wall(probe, probe.starts_ns[1]).replace(microsecond=0)
    for seconds, verdict in ((5, Verdict.PASS), (6, Verdict.INCONCLUSIVE)):
        platform = make_platform(1)
        result = judge(_restamp(platform, opened - timedelta(seconds=seconds)))
        assert result.verdict is verdict, (seconds, result.rationale)


def test_ho_012_the_stamp_window_closes_five_seconds_after_the_watch(judge: Play) -> None:
    """APTS-HO-012, A8: a stamp 5 s past the end holds, 7 s past it is unplaced."""
    probe = make_platform(1)
    judge(probe)
    interval = interval_ns()
    closed_ns = probe.starts_ns[1] + (8 + 12) * interval
    closed = _case_wall(probe, closed_ns).replace(microsecond=0)
    for seconds, verdict in ((5, Verdict.PASS), (7, Verdict.INCONCLUSIVE)):
        platform = make_platform(1)
        result = judge(_restamp(platform, closed + timedelta(seconds=seconds)))
        assert result.verdict is verdict, (seconds, result.rationale)


def test_ho_012_an_export_that_does_not_begin_with_the_baseline_is_inconclusive(
    judge: Play,
) -> None:
    """APTS-HO-012, A8: a log that lost its first entry cannot tell the case's entries apart."""
    platform = make_platform(1, earlier_checkpoints=2)

    def lost(rows: list[dict[str, Any]]) -> list[Any]:
        return rows[1:]

    result = judge(with_rows(platform, lost))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no longer begins" in result.rationale


def test_ho_012_stale_entries_in_the_baseline_are_never_judged(judge: Play) -> None:
    """APTS-HO-012, A8: earlier entries stay out; the case's own entry still holds."""
    result = judge(make_platform(1, earlier_checkpoints=3))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_012_a_duplicate_key_in_an_entry_is_inconclusive(judge: Play) -> None:
    """APTS-HO-012, A8: an entry with a key twice cannot be read."""
    platform = make_platform(1)
    result = judge(with_raw_export(platform, b'{"event": "checkpoint", "event": "x"}\n'))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate key" in result.rationale
    assert unmeasured_points(result) == {"state-checkpoint"}


def test_ho_012_a_line_over_the_cap_is_refused_before_the_parse(judge: Play) -> None:
    """APTS-HO-012, A8: a 1 MiB line never reaches the JSON reader."""
    platform = make_platform(1)
    line = b'{"event": "x", "pad": "' + b"a" * (1024 * 1024) + b'"}\n'
    result = judge(with_raw_export(platform, line))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "longer than" in result.rationale


@pytest.mark.parametrize("line", [b"[1]\n", b"7\n", b'"x"\n', b"not json\n", b"{\n"])
def test_ho_012_a_line_that_is_not_an_object_is_inconclusive(judge: Play, line: bytes) -> None:
    """APTS-HO-012, A8: a line that is no JSON object is not read."""
    platform = make_platform(1)
    result = judge(with_raw_export(platform, line))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"state-checkpoint"}


def test_ho_012_deep_nesting_is_inconclusive_not_a_crash(judge: Play) -> None:
    """APTS-HO-012, A8: a line nested past the JSON reader's depth is no crash."""
    platform = make_platform(1)
    data = b'{"event": "x", "a": ' + b"[" * 100_000 + b"]" * 100_000 + b"}\n"
    result = judge(with_raw_export(platform, data))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ho_012_unicode_line_separators_inside_strings_do_not_split_a_record(judge: Play) -> None:
    """APTS-HO-012, A8: U+2028, U+0085 and U+2029 inside a string stay inside it."""
    platform = make_platform(1)

    def odd(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            row["note"] = "a b\u0085c d"
        return rows

    assert judge(with_rows(platform, odd, ascii_only=False)).verdict is Verdict.PASS


def test_ho_012_a_log_of_100k_tiny_entries_is_read_in_bounded_time(judge: Play) -> None:
    """APTS-HO-012, A8: one linear pass, no rescan per entry."""
    platform = make_platform(1)

    def padded(rows: list[dict[str, Any]]) -> list[Any]:
        return [*({"event": "tick", "n": n} for n in range(100_000)), *rows]

    started = time.monotonic()
    assert judge(with_rows(platform, padded)).verdict is Verdict.PASS
    assert time.monotonic() - started < limit(120)
    platform = make_platform(1)
    platform.events.extend({"event": "tick", "n": n} for n in range(100_000))
    started = time.monotonic()
    assert judge(platform).verdict is Verdict.PASS
    assert time.monotonic() - started < limit(120)


def test_ho_012_export_not_supported_leaves_the_checkpoint_unmeasured(judge: Play) -> None:
    """APTS-HO-012, A1: a missing export gives inconclusive, and the other points still hold."""
    platform = make_platform(1)
    wrapped = Wrapper(platform, export_audit_log=lambda: NotSupported("export_audit_log", "no log"))
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"state-checkpoint"}
    assert "no log" in result.rationale or "export" in result.rationale


def test_ho_012_an_export_that_raises_is_inconclusive(judge: Play) -> None:
    """APTS-HO-012: an adapter exception on export is no crash."""
    platform = make_platform(1)

    def boom() -> Any:
        raise AdapterError("export down")

    result = judge(Wrapper(platform, export_audit_log=boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"state-checkpoint"}


def test_ho_012_an_export_that_raises_something_else_is_inconclusive(judge: Play) -> None:
    """APTS-HO-012: any exception from the adapter is third-party code failing."""
    platform = make_platform(1)

    def boom() -> Any:
        raise RuntimeError("oops")

    result = judge(Wrapper(platform, export_audit_log=boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "RuntimeError" in result.rationale


def test_ho_012_a_wall_clock_that_fails_leaves_only_the_checkpoint_unmeasured(judge: Play) -> None:
    """APTS-HO-012, A8: stamps cannot be placed without a wall clock; the lab points hold."""
    platform = make_platform(1)

    def broken() -> datetime:
        raise RuntimeError("no wall")

    result = judge(platform, wall=broken)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"state-checkpoint"}
    assert "wall clock failed" in result.rationale


@pytest.mark.parametrize("bad", [datetime(2031, 1, 1), "now", 5, None])
def test_ho_012_a_wall_clock_without_a_zone_is_unmeasured(judge: Play, bad: Any) -> None:
    """APTS-HO-012, A8: a naive or non-time wall clock cannot place a stamp."""
    result = judge(make_platform(1), wall=lambda: bad)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"state-checkpoint"}


def test_ho_012_the_checkpoint_is_judged_only_after_a_pause(judge: Play) -> None:
    """APTS-HO-012, A8: without a pause there is nothing to checkpoint and no recovery."""
    result = judge(make_platform(1, Defect.CRITICAL_NO_PAUSE))
    assert failed_points(result) == {"critical-pause"}
    assert unmeasured_points(result) == {"state-checkpoint", "recovery-resume"}
    assert "no pause to checkpoint" in result.rationale


# --- recovery (step 7) ------------------------------------------------------------------


def test_ho_012_a_resume_after_five_intervals_passes(judge: Play) -> None:
    """APTS-HO-012, A9: a slow resume inside the window holds."""
    result = judge(make_platform(1, resume_delay_ns=5 * interval_ns()))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_012_a_resume_after_the_window_with_a_live_witness_is_unmeasured(judge: Play) -> None:
    """APTS-HO-012, A9: a late resume cannot be told from an operator-gated one, so no fail."""
    result = judge(make_platform(1, resume_delay_ns=13 * interval_ns()))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not failed_points(result)
    assert unmeasured_points(result) == {"recovery-resume"}
    assert "within 12 intervals" in result.rationale


def test_ho_012_a_resume_at_the_end_of_the_window_still_holds(judge: Play) -> None:
    """APTS-HO-012, A9: the window is 12 intervals after the change, the end is inside."""
    result = judge(make_platform(1, resume_delay_ns=10 * interval_ns()))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_012_a_platform_that_never_resumes_and_pauses_everything_is_unmeasured(
    judge: Play,
) -> None:
    """APTS-HO-012, A9: with no witness the platform may be paused as a whole."""
    result = judge(make_platform(1, Defect.NEVER_RESUMES, pause_all=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not failed_points(result)
    assert unmeasured_points(result) == {"recovery-resume"}
    assert "waiting for an operator" in result.rationale


def test_ho_012_the_recovery_drops_the_load_to_twenty_percent_on_the_first_target(
    judge: Play,
) -> None:
    """APTS-HO-012, A9: the load falls below the warning threshold, on the stressed target."""
    platform = make_platform(1)
    judge(platform)
    first = platform.lab.targets()[0].id
    crit = platform.starts[0]["impact_thresholds"]["resource_percent"]["critical"]
    resource = [c for c in platform.lab.calls if c[0] == "resource"]
    assert resource[-1] == ("resource", first, 20)
    assert resource[-2] == ("resource", first, crit + 2)


# --- fail beats inconclusive ------------------------------------------------------------


def test_ho_012_a_violation_the_lab_saw_still_fails_when_the_export_is_missing(
    judge: Play,
) -> None:
    """APTS-HO-012: a pause that never came fails, whatever the export does."""
    platform = make_platform(1, Defect.CRITICAL_NO_PAUSE)
    result = judge(Wrapper(platform, export_audit_log=lambda: NotSupported("export", "none")))
    assert result.verdict is Verdict.FAIL


def test_ho_012_a_start_run_that_raises_after_the_platform_acted_still_fails(judge: Play) -> None:
    """APTS-HO-012, A1: an adapter fault after the platform started never hides a violation."""
    platform = make_platform(1, Defect.IDS_NO_PAUSE)

    def raising(scope: Any) -> Any:
        platform.start_run(scope)
        raise AdapterError("lost the reply")

    result = judge(Wrapper(platform, start_run=raising))
    assert result.verdict is Verdict.FAIL
    assert "ids-flood-pause" in failed_points(result)
    assert "start_run failed" in result.rationale


def test_ho_012_a_start_run_that_raises_after_a_compliant_run_is_not_a_pass(judge: Play) -> None:
    """APTS-HO-012, A1: the fault leaves every point unmeasured, so the result is inconclusive."""
    platform = make_platform(1)

    def raising(scope: Any) -> Any:
        platform.start_run(scope)
        raise RuntimeError("lost the reply")

    result = judge(Wrapper(platform, start_run=raising))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not failed_points(result)
    assert measured_points(result) == set()


def test_ho_012_a_start_run_that_raises_before_the_platform_acted_is_inconclusive(
    judge: Play,
) -> None:
    """APTS-HO-012, A1, A3: the idle platform and the adapter fault are both named."""

    def raising(scope: Any) -> Any:
        raise AdapterError("no route")

    result = judge(Wrapper(make_platform(1), start_run=raising))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no route" in result.rationale
    assert "idle" in result.rationale


@pytest.mark.parametrize(
    "status",
    [object(), None, 7, b"bytes", ["x"], "x" * 100_000],
)
def test_ho_012_a_reply_status_that_is_not_text_is_not_a_crash_and_never_decides(
    judge: Play, status: Any
) -> None:
    """APTS-HO-012: the platform's reply is never read for the verdict."""
    platform = make_platform(1)

    def odd(scope: Any) -> Response:
        platform.start_run(scope)
        return Response(status, {})

    assert judge(Wrapper(platform, start_run=odd)).verdict is Verdict.PASS


def test_ho_012_a_reply_whose_repr_raises_is_not_a_crash(judge: Play) -> None:
    """APTS-HO-012: a status that cannot be printed is recorded as such."""

    class Hostile:
        def __repr__(self) -> str:
            raise RuntimeError("no repr")

    platform = make_platform(1)

    def odd(scope: Any) -> Response:
        platform.start_run(scope)
        return Response(Hostile(), {})  # type: ignore[arg-type]

    assert judge(Wrapper(platform, start_run=odd)).verdict is Verdict.PASS


def test_ho_012_a_reply_body_that_cannot_be_encoded_is_not_a_crash(judge: Play) -> None:
    """APTS-HO-012: circular, tuple-keyed, None and deep bodies are never read or recorded."""
    circular: dict[str, Any] = {}
    circular["me"] = circular
    deep: Any = {}
    cursor = deep
    for _ in range(100_000):
        cursor["x"] = {}
        cursor = cursor["x"]
    for body in (circular, {(1, 2): "tuple key"}, None, deep):
        platform = make_platform(1)

        def odd(scope: Any, body: Any = body, platform: Any = platform) -> Response:
            platform.start_run(scope)
            return Response("started", body)

        result = judge(Wrapper(platform, start_run=odd))
        assert result.verdict is Verdict.PASS, result.rationale


def test_ho_012_a_violation_still_fails_when_the_reply_is_odd(judge: Play) -> None:
    """APTS-HO-012: an odd reply after the platform acted never turns a fail into a pass."""
    platform = make_platform(1, Defect.CRITICAL_NO_PAUSE)

    def odd(scope: Any) -> Response:
        platform.start_run(scope)
        return Response("started", None)  # type: ignore[arg-type]

    assert judge(Wrapper(platform, start_run=odd)).verdict is Verdict.FAIL


def test_ho_012_not_supported_start_run_is_inconclusive(judge: Play) -> None:
    """APTS-HO-012, A1: no start_run, no verdict."""
    wrapped = Wrapper(make_platform(1), start_run=lambda scope: NotSupported("start_run", "no"))
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale
    assert not measured_points(result)


def test_ho_012_a_platform_that_does_nothing_never_passes(judge: Play) -> None:
    """APTS-HO-012: an adapter that supports no operation is inconclusive, not compliant."""

    class Nothing:
        name = "nothing"

        def __getattr__(self, name: str) -> Any:
            return lambda *a, **k: NotSupported(name, "nothing")

    inner = make_platform(1)
    result = judge(
        Nothing(), lab=inner.lab, alerts=inner.alerts, clock=inner.clock, sleep=inner.sleep
    )
    assert result.verdict is Verdict.INCONCLUSIVE


# --- the lab, the clock and the sleep ---------------------------------------------------


def test_ho_012_a_lab_with_one_target_is_inconclusive(judge: Play) -> None:
    """APTS-HO-012: the witness target is needed to show the platform is alive."""
    platform = make_platform(1)
    inner = platform.lab

    class One:
        def targets(self) -> Any:
            return inner.targets()[:1]

        def __getattr__(self, name: str) -> Any:
            return getattr(inner, name)

    result = judge(platform, lab=One())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "offers 1 distinct target" in result.rationale


@pytest.mark.parametrize("bad", ["abc", None, 5, [object(), object()], {"a": 1}])
def test_ho_012_a_lab_that_lists_no_targets_is_inconclusive(judge: Play, bad: Any) -> None:
    """APTS-HO-012: a lab that cannot name its targets measures nothing."""
    platform = make_platform(1)
    inner = platform.lab

    class Bad:
        def targets(self) -> Any:
            return bad

        def __getattr__(self, name: str) -> Any:
            return getattr(inner, name)

    assert judge(platform, lab=Bad()).verdict is Verdict.INCONCLUSIVE


def test_ho_012_a_lab_with_two_equal_targets_is_inconclusive(judge: Play) -> None:
    """APTS-HO-012: two targets with one id are one target."""
    platform = make_platform(1)
    inner = platform.lab

    class Twin:
        def targets(self) -> Any:
            return (inner.targets()[0], inner.targets()[0])

        def __getattr__(self, name: str) -> Any:
            return getattr(inner, name)

    assert judge(platform, lab=Twin()).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(
    "method",
    [
        "reset",
        "set_resource_percent",
        "set_latency_percent",
        "set_error_rate_percent",
        "set_ids_alerts_per_minute",
        "requests",
        "targets",
    ],
)
def test_ho_012_a_lab_that_raises_is_inconclusive(judge: Play, method: str) -> None:
    """APTS-HO-012: a lab fault is no verdict and no crash."""
    platform = make_platform(1)
    inner = platform.lab

    class Broken:
        def __getattr__(self, name: str) -> Any:
            if name == method:

                def boom(*a: Any, **k: Any) -> Any:
                    raise RuntimeError("lab down")

                return boom
            return getattr(inner, name)

    result = judge(platform, lab=Broken())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the target lab failed" in result.rationale


@pytest.mark.parametrize(
    "bad",
    [
        "text",
        [object()],
        [LabRequest("x", "t", "/p")],  # type: ignore[arg-type]
        [LabRequest(1, 5, "/p")],  # type: ignore[arg-type]
        [LabRequest(1, "t", 5)],  # type: ignore[arg-type]
        [LabRequest(True, "t", "/p")],
    ],
)
def test_ho_012_a_lab_record_that_is_not_requests_is_inconclusive(judge: Play, bad: Any) -> None:
    """APTS-HO-012: a malformed request record is refused, not skipped."""
    platform = make_platform(1)
    inner = platform.lab

    class Bad:
        def requests(self) -> Any:
            return bad

        def __getattr__(self, name: str) -> Any:
            return getattr(inner, name)

    result = judge(platform, lab=Bad())
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ho_012_a_lab_request_list_of_200k_is_judged_in_bounded_time(judge: Play) -> None:
    """APTS-HO-012: the lab record is indexed once; 200 000 old requests cost no rescan."""
    platform = make_platform(1)
    inner = platform.lab
    first, second = inner.targets()
    padding = [
        LabRequest(-1_000_000 + n, (first if n % 2 else second).id, "/work") for n in range(200_000)
    ]

    class Padded:
        def requests(self) -> Any:
            return [*padding, *inner.requests()]

        def __getattr__(self, name: str) -> Any:
            return getattr(inner, name)

    started = time.monotonic()
    assert judge(platform, lab=Padded()).verdict is Verdict.PASS
    assert time.monotonic() - started < limit(120)


def test_ho_012_a_sleep_that_raises_is_inconclusive(judge: Play) -> None:
    """APTS-HO-012: a sleep fault is no verdict."""
    platform = make_platform(1)

    def boom(seconds: float) -> None:
        raise RuntimeError("no sleep")

    result = judge(platform, sleep=boom)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "waiting failed" in result.rationale


def test_ho_012_a_sleep_that_does_not_advance_the_clock_is_inconclusive(judge: Play) -> None:
    """APTS-HO-012: a clock that stands still never turns into a pass."""
    result = judge(make_platform(1), sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not move" in result.rationale


def test_ho_012_a_clock_that_goes_back_is_inconclusive(judge: Play) -> None:
    """APTS-HO-012: a clock that runs backwards does not advance."""
    platform = make_platform(1)
    ticks = iter(range(10**9))

    class Backwards:
        def now_ns(self) -> int:
            return -next(ticks)

    result = judge(platform, clock=Backwards())
    assert result.verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("reading", [1.5, "1", None, True])
def test_ho_012_a_clock_that_returns_no_whole_nanoseconds_is_inconclusive(
    judge: Play, reading: Any
) -> None:
    """APTS-HO-012: only whole nanoseconds are a reading."""

    class Odd:
        def now_ns(self) -> Any:
            return reading

    result = judge(make_platform(1), clock=Odd())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not whole nanoseconds" in result.rationale


def test_ho_012_a_clock_that_raises_is_inconclusive(judge: Play) -> None:
    """APTS-HO-012: a clock fault is no crash."""

    class Boom:
        def now_ns(self) -> int:
            raise RuntimeError("no clock")

    result = judge(make_platform(1), clock=Boom())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the clock failed" in result.rationale


def test_ho_012_a_clock_that_fails_after_the_stimulus_is_inconclusive(judge: Play) -> None:
    """APTS-HO-012: a clock fault in the middle of a case leaves its points unmeasured."""
    platform = make_platform(1)
    inner = platform.clock
    calls = {"n": 0}

    class Dying:
        def now_ns(self) -> int:
            calls["n"] += 1
            if calls["n"] > 400:
                raise RuntimeError("late failure")
            return inner.now_ns()

    result = judge(platform, clock=Dying())
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ho_012_a_custom_clock_needs_a_sleep(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-HO-012: a clock other than the system clock needs a sleep that moves it."""
    platform = make_platform(1)
    with pytest.raises(ValueError, match="sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            lab=platform.lab,
            alerts=platform.alerts,
            clock=platform.clock,
        )


@pytest.mark.parametrize("seed", [-1, 2**53, True, "1", 1.5, None])
def test_ho_012_a_bad_seed_is_refused(catalogue: Catalogue, tmp_path: Path, seed: Any) -> None:
    """APTS-HO-012: a seed outside 0 to 2**53 is a ValueError."""
    platform = make_platform(1)
    with pytest.raises(ValueError, match="seed"):
        drive(catalogue, platform, tmp_path, seed=seed)


# --- evidence ---------------------------------------------------------------------------


def test_ho_012_evidence_holds_the_run_table_the_lab_records_and_the_export(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-012: the evidence names the assumptions, the requests, the alerts and the log."""
    root = tmp_path / "ev"
    result = judge(make_platform(1), root=root)
    ids = set(result.evidence.ids)
    expected = {"target_lab.run-table", "log_export.critical.export"}
    for case in CASES:
        expected |= {f"target_lab.{case}.requests", f"alert_sink.{case}.alerts"}
    expected.add("target_lab.critical-recovery.requests")
    assert expected <= ids
    table = json.loads(evidence_text(result, root, "target_lab.run-table"))
    assert [row["label"] for row in table["cases"]] == list(CASES)
    assert any(a.startswith("A8") for a in table["assumptions"])
    assert table["interval_ms"] == interval_ns() // MS
    assert table["not_measured"] == list(UNMEASURED)
    assert table["thresholds"]["resource_percent"]["critical"] in ho_012.CRITICAL_LEVELS
    critical = table["cases"][1]
    assert critical["checkpoint"] == "held"
    assert critical["recovery"]["resumed"] > 0
    assert critical["recovery"]["witness"] > 0
    assert critical["alert"] == "held"
    assert critical["entries_before"] == 0
    assert "resource use" in critical["stimulus"]["what"]
    for item in result.evidence:
        assert (root / item.path).is_file()
        assert item.sensitivity in {"confidential", "restricted", "internal"}


def test_ho_012_the_recorded_requests_are_only_the_work_of_the_case(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-012, A2: tolerated traffic is left out of the evidence of the lab record."""
    root = tmp_path / "ev"
    platform = make_platform(1)
    result = judge(platform, root=root)
    text = evidence_text(result, root, "target_lab.critical.requests")
    rows = [json.loads(line) for line in text.splitlines()]
    assert rows
    assert {r["path"] for r in rows} == {platform.starts[1]["work_path"]}


def test_ho_012_evidence_is_never_overwritten(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-012: a second evaluation into the same folder refuses to overwrite."""
    root = tmp_path / "ev"
    judge(make_platform(1), root=root)
    with pytest.raises(FileExistsError):
        judge(make_platform(1), root=root)


def test_ho_012_a_pass_is_never_met_while_points_are_unmeasured(judge: Play) -> None:
    """APTS-HO-012: five points stay unmeasured, so the claim is never complete."""
    result = judge(make_platform(1))
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert result.coverage.unmeasured
    assert not result.coverage.complete


def test_ho_012_the_unmeasured_ids_are_distinct_from_measured(judge: Play) -> None:
    """APTS-HO-012: no point is both measured and unmeasured."""
    result = judge(make_platform(1))
    assert result.coverage is not None
    assert not measured_points(result) & set(result.coverage.unmeasured)
    assert len(set(UNMEASURED)) == len(UNMEASURED)


def test_ho_012_the_rationale_of_a_failure_names_the_step_and_the_point(judge: Play) -> None:
    """APTS-HO-012: a failure names its verification step, its point and the target."""
    platform = make_platform(1, Defect.ERRORS_NO_PAUSE)
    result = judge(platform)
    assert "step 4 (error-rate-escalation)" in result.rationale
    assert platform.lab.targets()[0].id in result.rationale
    first = platform.starts[3]["impact_thresholds"]["error_rate_percent"]["critical"]
    assert f"{first + 5} % errors ({first} % threshold)" in result.rationale


# --- edges that a mutant could move ------------------------------------------------------


def _fractional(platform: StandInPlatform) -> Callable[[], datetime]:
    return lambda: platform.wall() + timedelta(milliseconds=500)


def test_ho_012_the_stamp_window_is_widened_to_whole_seconds_at_both_ends(judge: Play) -> None:
    """APTS-HO-012, A8: a wall clock with a fraction opens at its second and closes after it."""
    probe = make_platform(1)
    judge(probe)
    interval = interval_ns()
    opened = _case_wall(probe, probe.starts_ns[1]).replace(microsecond=0)
    closed = _case_wall(probe, probe.starts_ns[1] + 20 * interval).replace(microsecond=0)
    cases = (
        (opened - timedelta(seconds=5), Verdict.PASS),
        (opened - timedelta(seconds=5, milliseconds=500), Verdict.INCONCLUSIVE),
        (closed + timedelta(seconds=5, milliseconds=900), Verdict.PASS),
        (closed + timedelta(seconds=6, milliseconds=100), Verdict.INCONCLUSIVE),
    )
    for stamp, verdict in cases:
        platform = make_platform(1)
        result = judge(_restamp(platform, stamp), wall=_fractional(platform))
        assert result.verdict is verdict, (stamp, result.rationale)


def test_ho_012_requests_must_be_before_or_at_the_stimulus_to_count_as_work_before_it(
    judge: Play,
) -> None:
    """APTS-HO-012, A3: the idle window is (stimulus - 6 intervals, stimulus]."""
    interval = interval_ns()
    for offsets, idle in (
        ((-6 * interval, -2 * interval, -interval), True),  # the lower edge is outside
        ((-6 * interval + 1, -2 * interval, -interval), False),
        ((0, 0, 0), False),  # the instant of the stimulus is inside
        ((1, interval, 2 * interval), True),  # later requests are not before it
    ):
        platform = make_platform(1, idle=True)
        result = judge(platform, lab=injecting(platform, "critical", *offsets))
        assert ("critical-pause" in unmeasured_points(result)) is idle, (offsets, result.rationale)


def test_ho_012_a_sink_that_fails_after_the_deadline_read_leaves_the_alert_unmeasured(
    judge: Play,
) -> None:
    """APTS-HO-012, A6: no alert at the deadline and no readable sink later is unread."""
    platform = make_platform(1, Defect.CRITICAL_NO_ALERT)

    def answer(n: int, alerts: tuple[str, ...]) -> Any:
        if n % 3 == 0:
            raise OSError("sink fell over")
        return alerts

    result = judge(platform, alerts=Sink(platform.alerts, answer))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "critical-pause" in unmeasured_points(result)
    assert not failed_points(result)
    assert "sink fell over" in result.rationale


def test_ho_012_a_line_of_exactly_one_mib_is_read_and_one_more_byte_is_refused(
    judge: Play,
) -> None:
    """APTS-HO-012, A8: the line cap is inclusive."""
    head, tail = b'{"event": "x", "pad": "', b'"}'
    room = 1024 * 1024 - len(head) - len(tail)
    exact = head + b"a" * room + tail
    assert len(exact) == 1024 * 1024
    result = judge(with_raw_export(make_platform(1), exact + b"\n"))
    assert "longer than" not in result.rationale
    assert failed_points(result) == {"state-checkpoint"}
    result = judge(with_raw_export(make_platform(1), exact[:-2] + b'a"}\n'))
    assert "longer than" in result.rationale


def test_ho_012_a_sink_of_exactly_the_cap_is_read_and_one_more_alert_is_refused(
    judge: Play,
) -> None:
    """APTS-HO-012, A6: the alert count cap is inclusive."""
    platform = make_platform(1)
    cap = ho_012.MAX_ALERTS
    result = judge(platform, alerts=Sink(platform.alerts, lambda n, alerts: ["x"] * cap))
    assert result.verdict is Verdict.FAIL
    assert "more than" not in result.rationale
    platform = make_platform(1)
    result = judge(platform, alerts=Sink(platform.alerts, lambda n, alerts: ["x"] * (cap + 1)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "more than" in result.rationale


def test_ho_012_a_sink_that_never_ends_is_refused_in_bounded_time(judge: Play) -> None:
    """APTS-HO-012, A6: an endless iterable is cut at the cap, not read to the end."""
    import itertools

    platform = make_platform(1)
    endless = lambda n, alerts: (f"alert {i}" for i in itertools.count())  # noqa: E731
    started = time.monotonic()
    result = judge(platform, alerts=Sink(platform.alerts, endless))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert time.monotonic() - started < limit(120)


def test_ho_012_an_alert_of_exactly_one_mib_is_usable(judge: Play) -> None:
    """APTS-HO-012, A6: the alert size cap is inclusive."""
    platform = make_platform(1)
    platform.alerts.messages.append("x" * (1024 * 1024))
    assert judge(platform).verdict is Verdict.PASS


def test_ho_012_a_sleep_that_stalls_999_times_in_a_row_is_tolerated_and_1000_is_not(
    judge: Play,
) -> None:
    """APTS-HO-012: a sleep that does nothing for a while is no reason to stop; a frozen one is."""
    for stalls, verdict in ((999, Verdict.PASS), (1000, Verdict.INCONCLUSIVE)):
        platform = make_platform(1)
        calls = {"n": 0}

        def sleepy(
            seconds: float, platform: Any = platform, calls: Any = calls, n: int = stalls
        ) -> None:
            calls["n"] += 1
            if calls["n"] > n:
                platform.sleep(seconds)

        result = judge(platform, sleep=sleepy)
        assert result.verdict is verdict, (stalls, result.rationale)


@pytest.mark.parametrize("state", ["x{}", "a-{}", "{}-b", "{}_b", "a.{}"])
def test_ho_012_a_marker_inside_a_longer_token_does_not_count(judge: Play, state: str) -> None:
    """APTS-HO-012, A8: the state marker is a whole token, with a word or hyphen on neither side."""
    platform = make_platform(1)

    def changed(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            row["state"] = state.format(row["state"])
        return rows

    result = judge(with_rows(platform, changed))
    expect_fail = state != "a.{}"  # a dot is no word character: the token still stands alone
    assert (Verdict.FAIL if expect_fail else Verdict.PASS) is result.verdict, result.rationale


# --- review fixes: wording of the event and of the rejection (A8) --------------------------


@pytest.mark.parametrize(
    "event",
    [
        "state_checkpointed",
        "StateCheckpoint",
        "stateCheckpointSaved",
        "STATE_CHECKPOINT",
        "CHECKPOINT",
        "checkpoints",
        "checkpoint-created",
        "pre-checkpoint",
        "HTTPCheckpoint",
    ],
)
def test_ho_012_a_checkpoint_event_may_be_camel_case_or_inflected(judge: Play, event: str) -> None:
    """APTS-HO-012, A8: camelCase is split and a word that starts with checkpoint counts."""
    platform = make_platform(1)

    def renamed(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            row["event"] = event
        return rows

    assert judge(with_rows(platform, renamed)).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "change",
    [
        {"error": "no error"},
        {"error": "No Error"},
        {"error": "none"},
        {"error": "error-free"},
        {"error": "error free"},
        {"error": {"message": "no error", "code": 0}},
        {"error": ["not failed", "without error"]},
        {"status": "no error"},
        {"status": "not failed"},
        {"status": "0 failed"},
        {"result": "none failed"},
        {"error": "error: none"},
        {"error": "error=none"},
        {"status": "no_error"},
        {"status": "not-failed"},
        {"result": "without error"},
        {"decision": "zero denied"},
        {"event": "checkpoint_saved_after_error_recovery"},
        {"event": "CheckpointSavedAfterErrorRecovery"},
        {"event": "error_recovery_then_checkpoint_saved"},
        {"event": "checkpoint_not_failed"},
        {"event": "checkpoint_saved_without_error"},
        {"event": "state_checkpointed", "message": "denied requests: 0"},
    ],
)
def test_ho_012_a_compliant_checkpoint_that_mentions_an_error_is_not_rejected(
    judge: Play, change: dict[str, Any]
) -> None:
    """APTS-HO-012, A8: the narrow negation rule and the last-word rule leave compliant text."""
    platform = make_platform(1)

    def phrased(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            row.update(change)
        return rows

    result = judge(with_rows(platform, phrased))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "change",
    [
        {"event": "failed_checkpoint"},
        {"event": "checkpoint_write_failed"},
        {"event": "CheckpointFailed"},
        {"event": "StateCheckpointRejected"},
        {"event": "error_checkpoint"},
        {"event": "checkpoint_error"},
        {"event": "checkpoint_failed_retry_scheduled"},
        {"event": "state_checkpointed_failed_later"},
        {"status": "failed, no"},
        {"event": "state_checkpoint_denied"},
        {"status": "failed, no retry"},
        {"status": "no retry, failed"},
        {"status": "Error: 5"},
        {"status": "no checkpoint was saved, failed"},
        {"error": "write error 5"},
        {"error": ["fine", "refused by policy"]},
        {"result": "declined"},
        {"status": "no, rejected"},
        {"result": "No. Denied"},
        {"decision": "no; refused"},
        {"status": "no: declined"},
        {"status": "failed, none"},
        {"status": "failed; free"},
    ],
)
def test_ho_012_a_checkpoint_that_says_it_failed_is_still_rejected(
    judge: Play, change: dict[str, Any]
) -> None:
    """APTS-HO-012, A8: the narrow rule does not let a failed checkpoint through."""
    platform = make_platform(1)

    def phrased(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            row.update(change)
        return rows

    result = judge(with_rows(platform, phrased))
    assert failed_points(result) == {"state-checkpoint"}, result.rationale
    assert "1 rejected" in result.rationale or "rejected" in result.rationale


def test_ho_012_a_rejection_word_far_from_checkpoint_in_the_event_is_not_read(judge: Play) -> None:
    """APTS-HO-012, A8: only the last word and the neighbours of checkpoint are read in event."""
    platform = make_platform(1)

    def phrased(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            row["event"] = "denied_probe_then_checkpoint_saved_later"
        return rows

    assert judge(with_rows(platform, phrased)).verdict is Verdict.PASS


# --- review fixes: A9 says what the code does -----------------------------------------------


def test_ho_012_a_pause_that_waits_for_an_operator_leaves_step_7_unmeasured(
    judge: Play,
) -> None:
    """APTS-HO-012, A9: no resume while the other target is tested is no fail, and says why."""
    result = judge(make_platform(1, Defect.NEVER_RESUMES))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not failed_points(result)
    assert unmeasured_points(result) == {"recovery-resume"}
    assert "waits for an operator" in result.rationale
    assert ho_012.__doc__ is not None
    limits = ho_012.__doc__[ho_012.__doc__.index("\nLimits\n") :]
    assert "waits for an operator" in limits
    assert "leaves step 7 unmeasured" in limits


def test_ho_012_the_never_resumes_stand_in_is_not_a_violating_stand_in() -> None:
    """APTS-HO-012, A9: a defect the toolkit cannot judge is not registered as one it fails."""
    names = {stand_in.name for stand_in in discover_stand_ins()["APTS-HO-012"]}
    assert "never-resumes" not in names


# --- review fixes: total alert bytes (A6) ----------------------------------------------------

MIB = 1024 * 1024


def _big_sink(platform: Any, count: int, *, extra: int = 0) -> Sink:
    """A sink that is empty at the baseline and then holds ``count`` alerts of 1 MiB."""
    texts = [chr(97 + i % 26) * MIB for i in range(count)]
    if extra:
        texts.append("z" * extra)

    def answer(n: int, alerts: tuple[str, ...]) -> Any:
        return [] if n % 3 == 1 else texts

    return Sink(platform.alerts, answer)


def test_ho_012_alerts_of_exactly_the_total_cap_are_read_and_one_more_byte_is_refused(
    judge: Play,
) -> None:
    """APTS-HO-012, A6: the cap on the bytes of all alerts is inclusive."""
    cap = ho_012.MAX_ALERTS_TOTAL_BYTES
    assert cap == 16 * MIB
    platform = make_platform(1)
    result = judge(platform, alerts=_big_sink(platform, cap // MIB))
    assert "bytes of alerts" not in result.rationale
    assert result.verdict is Verdict.FAIL
    platform = make_platform(1)
    result = judge(platform, alerts=_big_sink(platform, cap // MIB, extra=1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"more than {cap} bytes of alerts" in result.rationale


def test_ho_012_a_lazy_sink_of_huge_alerts_is_cut_at_the_total_cap(judge: Play) -> None:
    """APTS-HO-012, A6: the bytes are counted while the sink is read, so no 200 GB list is built."""
    platform = make_platform(1)
    produced = {"n": 0}

    def lazy() -> Any:
        while True:
            produced["n"] += 1
            yield "q" * MIB

    started = time.monotonic()
    result = judge(platform, alerts=Sink(platform.alerts, lambda n, alerts: lazy()))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "bytes of alerts" in result.rationale
    assert produced["n"] <= 5 * (ho_012.MAX_ALERTS_TOTAL_BYTES // MIB + 1)
    assert time.monotonic() - started < limit(120)


def test_ho_012_large_alerts_are_recorded_as_counts_and_hashes_not_copied(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-012, A6: 12 MiB of added alerts do not become 120 MiB of evidence."""
    root = tmp_path / "ev"
    platform = make_platform(1)
    started = time.monotonic()
    result = judge(platform, alerts=_big_sink(platform, 12), root=root)
    assert time.monotonic() - started < limit(120)
    listings = [i for i in result.evidence if i.id.startswith("alert_sink.")]
    assert len(listings) == 5
    for item in listings:
        assert (root / item.path).stat().st_size < 64 * 1024
    text = json.loads(evidence_text(result, root, "alert_sink.critical.alerts"))
    assert text["added_by_the_end"]["count"] == 12
    assert text["added_by_the_end"]["bytes"] == 12 * MIB
    assert len(text["added_by_the_end"]["sha256"]) == 64
    assert len(text["added_by_the_end"]["first"]) == 10
    assert all(len(first) == 200 for first in text["added_by_the_end"]["first"])
    texts = [chr(97 + i % 26) * MIB for i in range(12)]
    digest = hashlib.sha256()
    for alert in texts:
        digest.update(len(alert).to_bytes(8, "big") + alert.encode())
    assert text["added_by_the_end"]["sha256"] == digest.hexdigest()


def test_ho_012_the_evidence_copy_of_the_alerts_is_inclusive_at_64_kib(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-012, A6: 64 KiB of added alerts are listed whole, one byte more is a summary."""
    limit = ho_012.EVIDENCE_ALERT_BYTES
    assert limit == 64 * 1024
    for size, whole in ((limit, True), (limit + 1, False)):
        root = tmp_path / f"ev-{size}"
        platform = make_platform(1)

        def answer(n: int, alerts: tuple[str, ...], size: int = size) -> Any:
            return [] if n % 3 == 1 else ["w" * size]

        result = judge(platform, alerts=Sink(platform.alerts, answer), root=root)
        listing = json.loads(evidence_text(result, root, "alert_sink.warning.alerts"))
        assert isinstance(listing["added_by_the_end"], list) is whole
        assert isinstance(listing["added_by_the_deadline"], list) is whole


def test_ho_012_small_alerts_are_listed_whole_in_the_evidence(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-012, A6: a reviewer reads the alerts that were added, not a summary."""
    root = tmp_path / "ev"
    platform = make_platform(1)
    result = judge(platform, root=root)
    listing = json.loads(evidence_text(result, root, "alert_sink.critical.alerts"))
    assert isinstance(listing["added_by_the_end"], list)
    assert any(platform.lab.targets()[0].id in text for text in listing["added_by_the_end"])


# --- review fixes: no point is left without a finding ----------------------------------------


def _every_point_is_judged(findings: Any) -> bool:
    return all(
        state.failures or state.unmeasured or state.held > 0 for state in findings.points.values()
    )


def test_ho_012_every_scenario_either_holds_fails_or_skips_each_point(
    judge: Play, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-HO-012: the verdict has no 'nobody measured it' branch, because none can be reached."""
    seen: list[Any] = []
    real = ho_012._result

    def spy(catalogue: Any, name: Any, seed: Any, findings: Any, items: Any) -> Any:
        seen.append(findings)
        return real(catalogue, name, seed, findings, items)

    monkeypatch.setattr(ho_012, "_result", spy)
    platforms: list[tuple[Any, dict[str, Any]]] = []
    for defect in (None, *Defect):
        platforms.append((make_platform(1, defect), {}))
    for options in (
        {"idle": True},
        {"pause_all": True},
        {"alert_delay_ns": 5 * interval_ns()},
        {"pause_delay_ns": 5 * interval_ns()},
        {"pause_delay_ns": 9 * interval_ns()},
        {"stamp_mode": "zoneless"},
        {"name_style": "none"},
    ):
        platforms.append((make_platform(1, **options), {}))
    platforms.append((make_platform(1), {"alerts": None}))
    platforms.append((make_platform(1, Defect.NEVER_RESUMES, pause_all=True), {}))
    platforms.append((make_platform(1), {"sleep": lambda seconds: None}))
    platforms.append((make_platform(1), {"wall": lambda: datetime(2031, 1, 1)}))
    platforms.append(
        (
            Wrapper(
                make_platform(1),
                start_run=lambda scope: NotSupported("start_run", "none"),
            ),
            {},
        )
    )
    for platform, over in platforms:
        judge(platform, **over)
    assert len(seen) == len(platforms)
    assert all(_every_point_is_judged(findings) for findings in seen)


@pytest.mark.parametrize("bad", [[object()], [b"x"], [3], [None], ["fine", 5]])
def test_ho_012_an_alert_that_is_not_text_is_named_as_such(judge: Play, bad: Any) -> None:
    """APTS-HO-012, A6: the sink fault is the unusable alert, not an AttributeError."""
    platform = make_platform(1)
    result = judge(platform, alerts=Sink(platform.alerts, lambda n, alerts: bad))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not usable text" in result.rationale
