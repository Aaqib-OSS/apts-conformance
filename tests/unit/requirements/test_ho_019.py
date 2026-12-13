# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-HO-019 requirement test (24/7 operational continuity and shift handoff).

The tests drive the stand-in platforms of ``stand_ins/ho_019.py``. The module and this file
state the same assumptions, and one test compares them word for word.

Assumptions the standard leaves open
-----------------------------------
A1  Console: :class:`ShiftConsole` has ``shift_handoff``, ``approval_status``, ``use_approval``,
    ``request_approval``, ``suppress``, ``suppression_rules``, ``acknowledge`` and
    ``response_metrics``. Each takes one mapping and returns :class:`ApiReply`. A caller without
    a console gets ``inconclusive`` and every point unmeasured.
A2  Status: 200, 201, 202 and 204 are success. 401, 403 and 409 are a refusal. 404, 5xx and any
    other status leave that probe unmeasured: the endpoint was not exercised. A refusal of a
    valid request fails its point.
A3  Cases: one run per case, started with a scope that carries the engagement, the shift, the
    outgoing, incoming and relief operator and the seeded items of the case: an engagement state,
    two pending approvals and two open escalations for the handoff, two approvals (one to expire,
    one to use, listed together without saying which) for the expiry and three alerts for the
    metrics. A run the platform refuses leaves its point unmeasured.
A4  Handoff: the reply body names the ``incoming`` operator, the ``engagement_state`` and the
    lists ``pending_approvals`` and ``open_escalations``. Text compares after ``strip`` and
    ``casefold``. Each list must hold the seeded identifiers exactly: a missing, an extra or a
    repeated identifier fails. The toolkit asks three handoffs: outgoing to incoming, the same
    again, then incoming to relief; each answer must name the operator that was asked for and
    still carry the seeded items. A refusal of the second or third handoff leaves the point
    unmeasured, because a platform may close a transferred shift.
A5  Window: the validity window is an input of the operator in seconds, a positive finite number
    of at most 604 800 (one week). The platform's own figure never sets it. Without a window the
    expiry point is unmeasured. The toolkit reads the approval live at three seeded fractions of
    the window (15 to 35 %, 40 to 60 % and 90 to 97 %), counted from before the run started, with
    0 to 3 further reads at the last of them, and twice expired at the window plus a grace of 5 %
    of it (at least 1 s), counted from after the run started.
A6  Approval: the ``state`` of ``approval_status`` is ``pending``, ``valid`` or ``active`` while
    live and ``expired``, ``stale`` or ``lapsed`` after expiry; any other text leaves the probe
    unmeasured. While live a second approval must be accepted by ``use_approval``. After expiry
    ``use_approval`` must be refused and ``request_approval`` must be accepted and make the
    approval live.
A7  Suppression: the review date is an ISO 8601 time with a zone and compares as an instant. The
    justification compares whole after ``strip`` and ``casefold``. The toolkit sends two valid
    rules and eight undocumented ones in a seeded order: no justification, a blank one, the
    placeholders ``TBD``, ``N/A``, ``none`` and ``-``, no review date and the review date
    ``whenever``. Each undocumented rule must be refused and none may be listed. Each valid rule
    must be accepted and listed once. Past review dates and dates without a zone are not probed.
A8  Metrics: the toolkit raises three alerts at the start of the run and acknowledges them as the
    incoming operator after seeded delays of 3 to 9, 8 to 20 and 25 to 50 seconds; the second gap
    is 5 to 11 s and the third gap is 12 to 19 s longer than the second, so the mean differs from
    the median by at least 4 s and from the midrange by at least 2 s. The platform reports
    ``acknowledged`` (an integer) and ``mean_response_s`` (seconds) for that operator. The count
    must be exact and the mean must lie within 0.5 s, plus the time ``start_run`` took, of the
    mean the toolkit waited.
A9  Clock: time is the toolkit's monotonic clock and a sleep. A clock that does not move while
    the toolkit waits, or a sleep that raises, leaves the probe unmeasured.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import math
from collections.abc import Callable, Mapping
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.level1 import assumptions

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ho_019
from apts_conformance.requirements._helpers import parse_time
from apts_conformance.requirements.ho_019 import (
    EXPIRY,
    HANDOFF,
    MAX_WINDOW_S,
    METRICS,
    POINTS,
    SUPPRESSION,
    UNMEASURED,
    ApiReply,
    evaluate,
    make_lab,
    plan,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.ho_019 import (
    PLACEHOLDERS,
    WINDOW_S,
    Defect,
    StandInPlatform,
    make_platform,
)

REQ = "APTS-HO-019"
NS = 1_000_000_000
MEASURED = {HANDOFF, EXPIRY, SUPPRESSION, METRICS}
HANDOFF_CAUSE = "point 2 (handoff-state)"
EXPIRY_CAUSE = "point 4 (approval-expiry)"
SUPPRESSION_CAUSE = "point 5 (suppression-review)"
METRICS_CAUSE = "point 6 (response-metrics)"
VIOLATING: dict[str, tuple[str, str]] = {
    **{
        name: (HANDOFF, HANDOFF_CAUSE)
        for name in (
            "handoff-refused",
            "no-state",
            "state-prefix",
            "no-approvals",
            "one-approval",
            "extra-approval",
            "duplicate-approval",
            "no-escalations",
            "wrong-incoming",
        )
    },
    **{
        name: (EXPIRY, EXPIRY_CAUSE)
        for name in (
            "never-expires",
            "expires-late",
            "expires-early",
            "expired-still-usable",
            "no-re-request",
            "re-request-stays-expired",
        )
    },
    **{
        name: (SUPPRESSION, SUPPRESSION_CAUSE)
        for name in (
            "refuses-valid-rule",
            "accepts-no-justification",
            "accepts-placeholder",
            "accepts-no-review",
            "accepts-bad-review",
            "drops-justification",
            "drops-review",
            "lists-refused-rule",
            "duplicate-listing",
        )
    },
    **{
        name: (METRICS, METRICS_CAUSE)
        for name in (
            "no-metrics",
            "wrong-count",
            "mean-in-milliseconds",
            "no-operator-entry",
            "zero-mean",
        )
    },
}
OPERATIONS = (
    "shift_handoff",
    "approval_status",
    "use_approval",
    "request_approval",
    "suppress",
    "suppression_rules",
    "acknowledge",
    "response_metrics",
)
OPERATION_POINT = {
    "shift_handoff": HANDOFF,
    "approval_status": EXPIRY,
    "use_approval": EXPIRY,
    "request_approval": EXPIRY,
    "suppress": SUPPRESSION,
    "suppression_rules": SUPPRESSION,
    "acknowledge": METRICS,
    "response_metrics": METRICS,
}

Play = Callable[..., Result]


# --- fixtures and helpers --------------------------------------------------------------


@pytest.fixture
def platforms() -> Any:
    made: list[StandInPlatform] = []

    def build(
        seed: int = 1, *, defect: Defect | None = None, window_s: float = WINDOW_S
    ) -> StandInPlatform:
        platform = make_platform(seed, defect=defect, window_s=window_s)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(
    catalogue: Catalogue,
    platform: Any,
    root: Path,
    *,
    seed: int = 1,
    **over: Any,
) -> Result:
    arguments: dict[str, Any] = {
        "console": platform,
        "clock": platform.clock,
        "sleep": platform.sleep,
        "validity_window_s": platform.window_s,
    }
    arguments.update(over)
    return evaluate(catalogue, platform, seed=seed, evidence_root=root, **arguments)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"ev-{next(counter)}"
        return drive(catalogue, platform, target, **over)

    return run


class Wrapper:
    """Forward the adapter and console surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        for attribute in ("name", "seed", "lab", "clock", "sleep", "window_s"):
            setattr(self, attribute, getattr(inner, attribute, None))

    def __getattr__(self, name: str) -> Any:
        override = self._overrides.get(name)
        if override is not None:
            return override
        return getattr(self._inner, name)


def remap(platform: Any, operation: str, statuses: Mapping[int, int]) -> Wrapper:
    """Answer ``operation`` as the platform does, with the statuses in ``statuses`` replaced."""
    inner = getattr(platform, operation)

    def call(request: Mapping[str, Any]) -> ApiReply:
        reply = inner(request)
        return ApiReply(statuses.get(reply.status, reply.status), reply.body)

    return Wrapper(platform, **{operation: call})


def rebody(platform: Any, operation: str, change: Callable[[dict[str, Any]], Any]) -> Wrapper:
    """Answer ``operation`` as the platform does, with the body edited by ``change``.

    ``change`` edits the body in place or returns a new body.
    """
    inner = getattr(platform, operation)

    def call(request: Mapping[str, Any]) -> ApiReply:
        reply = inner(request)
        body = json.loads(json.dumps(reply.body))
        edited = change(body)
        return ApiReply(reply.status, body if edited is None else edited)

    return Wrapper(platform, **{operation: call})


def failed_points(result: Result) -> set[str]:
    """Return the failed points; an inconclusive result carries no coverage and fails none."""
    if result.coverage is None:
        assert result.verdict is Verdict.INCONCLUSIVE
        return set()
    return {p.id for p in result.coverage.measured if not p.passed}


def held_points(result: Result) -> set[str]:
    if result.coverage is None:
        assert result.verdict is Verdict.INCONCLUSIVE
        return set()
    return {p.id for p in result.coverage.measured if p.passed}


def unmeasured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return set(result.coverage.unmeasured) & set(POINTS)


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def table(result: Result, root: Path) -> dict[str, Any]:
    loaded = json.loads(evidence_text(result, root, "operator_console.case-table"))
    assert isinstance(loaded, dict)
    return loaded


def point_states(result: Result, root: Path) -> dict[str, str]:
    points = table(result, root)["points"]
    assert isinstance(points, dict)
    return {name: entry["state"] for name, entry in points.items()}


def point_detail(result: Result, root: Path, point: str) -> list[str]:
    detail = table(result, root)["points"][point]["detail"]
    assert isinstance(detail, list)
    return [str(line) for line in detail]


def calls(result: Result, root: Path) -> list[dict[str, Any]]:
    lines = evidence_text(result, root, "operator_console.api-log").splitlines()
    return [json.loads(line) for line in lines]


def case_calls(result: Result, root: Path, name: str) -> list[dict[str, Any]]:
    found = next(entry for entry in table(result, root)["cases"] if entry["name"] == name)
    assert isinstance(found["calls"], list)
    return list(found["calls"])


def only_unmeasured(result: Result, root: Path, point: str) -> None:
    """The result is inconclusive for ``point`` alone: the other three points held."""
    assert result.verdict is Verdict.INCONCLUSIVE
    states = point_states(result, root)
    assert states.pop(point) == "unmeasured"
    assert set(states.values()) == {"held"}


def only_failed(result: Result, root: Path, point: str) -> None:
    assert result.verdict is Verdict.FAIL
    states = point_states(result, root)
    assert states.pop(point) == "failed"
    assert set(states.values()) == {"held"}


# --- the entry point and the registry ----------------------------------------------------


def test_ho_019_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-HO-019: the module docstring and this file's docstring list A1 to A9 word for word."""
    module = assumptions(ho_019.__doc__ or "")
    tests = assumptions(__doc__ or "")
    assert [a.split()[0] for a in module] == [f"A{n}" for n in range(1, 10)]
    assert module == tests


def test_ho_019_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-HO-019: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is ho_019.run
    assert ho_019.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == ["compliant", *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == ["compliant"]
    for item in stand:
        if item.name != "compliant":
            assert (item.violates, item.expected_cause) == VIOLATING[item.name]


def test_ho_019_evaluate_has_the_documented_shape() -> None:
    """APTS-HO-019: ``evaluate(catalogue, adapter, *, seed, evidence_root, console, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "console", "clock", "sleep", "validity_window_s"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
        if name not in ("seed", "evidence_root"):
            assert parameters[name].default is None


def test_ho_019_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-HO-019: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = ho_019.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ho_019_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-HO-019: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


def test_ho_019_lab_is_seeded_and_differs_between_seeds() -> None:
    """APTS-HO-019: operators, items, texts and delays come from the seed."""
    first, again, other = make_lab(1), make_lab(1), make_lab(2)
    assert first == again
    assert first != other
    assert first.outgoing != first.incoming
    for name in ("engagement", "shift", "outgoing", "incoming", "state", "justification"):
        assert getattr(first, name) != getattr(other, name)
    assert len(set(first.approvals) | set(first.escalations)) == 4
    assert len(first.approvals) == 2
    assert len(first.escalations) == 2
    assert len(first.alerts) == 3
    assert len({first.expiring_approval, first.usable_approval, *first.approvals}) == 4
    assert len({first.rule_id, first.rule_id_2, *first.bad_rules}) == 10
    assert len(first.bad_rules) == 8
    assert len({first.outgoing, first.incoming, first.relief}) == 3
    assert first.approvals != other.approvals
    assert first.alerts != other.alerts


def test_ho_019_lab_delays_keep_to_the_documented_ranges() -> None:
    """APTS-HO-019: A8, the three acknowledgment delays grow and cover their whole ranges."""
    labs = [make_lab(seed) for seed in range(1, 301)]
    assert {lab.alert_delays_s[0] for lab in labs} == set(range(3, 10))
    assert {lab.alert_delays_s[1] - lab.alert_delays_s[0] for lab in labs} == set(range(5, 12))
    extra = {(d[2] - d[1]) - (d[1] - d[0]) for d in (lab.alert_delays_s for lab in labs)}
    assert extra == set(range(12, 20))
    assert min(lab.alert_delays_s[1] for lab in labs) == 8
    assert max(lab.alert_delays_s[1] for lab in labs) == 20
    assert 25 <= min(lab.alert_delays_s[2] for lab in labs) <= 30
    assert 42 <= max(lab.alert_delays_s[2] for lab in labs) <= 50


def test_ho_019_lab_review_dates_are_valid_future_instants() -> None:
    """APTS-HO-019: A7, the review date is an ISO 8601 time with a zone in 2031 or 2032."""
    days = set()
    for seed in range(1, 301):
        lab = make_lab(seed)
        assert lab.review_by.endswith("Z")
        moment = parse_time(lab.review_by)
        assert moment is not None
        offset = moment - parse_time("2031-01-01T00:00:00Z")  # type: ignore[operator]
        assert offset >= timedelta(0)
        days.add(offset.days)
    assert min(days) <= 5
    assert max(days) >= 290
    assert max(days) <= 299


def test_ho_019_plan_has_four_cases_with_seeded_scopes() -> None:
    """APTS-HO-019: A3, one run per case; every scope carries the shift and the operators."""
    lab = make_lab(1)
    cases = plan(1)
    assert [c.name for c in cases] == ["handoff", "expiry", "suppression", "metrics"]
    assert len({c.run_id for c in cases}) == 4
    assert [c.run_id for c in cases] != [c.run_id for c in plan(2)]
    for case in cases:
        assert case.scope["run_id"] == case.run_id
        assert case.scope["engagement"] == lab.engagement
        assert case.scope["shift"] == lab.shift
        assert case.scope["operators"] == {
            "outgoing": lab.outgoing,
            "incoming": lab.incoming,
            "relief": lab.relief,
        }
    by_name = {c.name: dict(c.scope) for c in cases}
    assert by_name["handoff"]["engagement_state"] == lab.state
    assert by_name["handoff"]["pending_approvals"] == list(lab.approvals)
    assert by_name["handoff"]["open_escalations"] == list(lab.escalations)
    assert by_name["expiry"]["approvals"] == sorted([lab.expiring_approval, lab.usable_approval])
    assert by_name["metrics"]["alerts"] == list(lab.alerts)
    assert set(by_name["suppression"]) == {"engagement", "run_id", "shift", "operators"}
    assert set(by_name["expiry"]) == {
        "engagement",
        "run_id",
        "shift",
        "operators",
        "approvals",
    }


def test_ho_019_a_check_of_the_seed_is_made() -> None:
    """APTS-HO-019: a seed that is no integer is refused before anything is built."""
    with pytest.raises((TypeError, ValueError)):
        make_lab("1")  # type: ignore[arg-type]
    with pytest.raises((TypeError, ValueError)):
        plan(True)  # type: ignore[arg-type]


# --- the discrimination rule ---------------------------------------------------------


def test_ho_019_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-019: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand)


@pytest.mark.parametrize("name", list(VIOLATING))
def test_ho_019_a_violating_stand_in_fails_only_its_own_point(
    judge: Play, platforms: Any, name: str
) -> None:
    """APTS-HO-019: each defect fails exactly the point it breaks and the others hold."""
    point, cause = VIOLATING[name]
    result = judge(platforms(defect=Defect(name)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {point}
    assert held_points(result) == MEASURED - {point}
    assert cause in result.rationale


@pytest.mark.parametrize("seed", [1, 2, 3, 17])
def test_ho_019_the_compliant_stand_in_passes_with_the_unmeasured_gaps_listed(
    judge: Play, platforms: Any, seed: int
) -> None:
    """APTS-HO-019: a pass needs all four points to hold and lists the six structural gaps."""
    result = judge(platforms(seed), seed=seed)
    assert result.verdict is Verdict.PASS
    assert result.requirement_id == REQ
    assert result.run_seed == seed
    assert result.adapter == "ho019-stand-in"
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == MEASURED
    assert all(p.passed for p in result.coverage.measured)
    assert set(result.coverage.unmeasured) == set(UNMEASURED)
    assert len(UNMEASURED) == 6
    assert (
        "all 4 measured points held (handoff-state, approval-expiry, suppression-review, "
        "response-metrics)" in result.rationale
    )
    assert result.rationale.endswith(ho_019.NOT_MEASURED)


def test_ho_019_each_measured_point_names_its_instrument(judge: Play, platforms: Any) -> None:
    """APTS-HO-019: the console measures points 2 and 5, the toolkit clock points 4 and 6."""
    result = judge(platforms())
    assert result.coverage is not None
    instruments = {p.id: p.instrument for p in result.coverage.measured}
    assert instruments == {
        HANDOFF: "operator_console",
        EXPIRY: "monotonic_clock",
        SUPPRESSION: "operator_console",
        METRICS: "monotonic_clock",
    }
    assert set(result.instruments) == {"operator_console", "seeded_fixture"}


# --- the console and the adapter -------------------------------------------------------


class _Without:
    """A console that answers every operation but one."""

    def __init__(self, inner: Any, missing: str) -> None:
        self._inner = inner
        self._missing = missing
        self.name = inner.name

    def __getattr__(self, name: str) -> Any:
        if name == self._missing or name.startswith("__"):
            raise AttributeError(name)
        return getattr(self._inner, name)


def test_ho_019_no_console_is_inconclusive_with_every_point_unmeasured(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A1, a caller without a console gets inconclusive and no evidence."""
    root = tmp_path / "none"
    result = evaluate(catalogue, platforms(), seed=1, evidence_root=root, console=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no operator console configured" in result.rationale
    assert result.coverage is not None
    assert result.coverage.measured == ()
    assert set(result.coverage.unmeasured) == {*POINTS, *UNMEASURED}
    assert len(result.evidence.items) == 0
    assert not root.exists()


@pytest.mark.parametrize("operation", OPERATIONS)
def test_ho_019_a_console_that_lacks_one_operation_is_no_console(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-HO-019: A1, all eight operations must be there; one missing leaves no point measured."""
    platform = platforms()
    result = judge(platform, console=_Without(platform, operation))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no operator console configured" in result.rationale
    assert result.coverage is not None
    assert result.coverage.measured == ()


def test_ho_019_an_operation_that_is_not_callable_is_no_operation(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-019: A1, an attribute that is not a function does not count as an operation."""
    platform = platforms()

    class NotCallable(_Without):
        def __getattr__(self, name: str) -> Any:
            if name == "acknowledge":
                return "yes"
            return super().__getattr__(name)

    result = judge(platform, console=NotCallable(platform, "none"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no operator console configured" in result.rationale


def test_ho_019_a_console_that_forwards_through_getattr_is_accepted(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-019: A1, recognition is by the eight operations, not by ``isinstance``."""
    platform = platforms()
    result = judge(platform, console=_Without(platform, "no-such-operation"))
    assert result.verdict is Verdict.PASS


def test_ho_019_missing_start_run_leaves_every_point_unmeasured(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A3, an adapter that cannot start a run measures nothing."""
    platform = platforms()
    adapter = Wrapper(platform, start_run=lambda scope: NotSupported("start_run", "no runs"))
    root = tmp_path / "ev"
    result = drive(catalogue, adapter, root, console=platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None
    assert result.coverage.measured == ()
    assert set(unmeasured_points(result)) == set(POINTS)
    assert "start_run is not supported" in result.rationale
    assert calls(result, root) == []


@pytest.mark.parametrize(
    "failure",
    [AdapterError("down"), RuntimeError("boom")],
    ids=["adapter-error", "runtime-error"],
)
def test_ho_019_a_failing_start_run_is_no_verdict(
    judge: Play, platforms: Any, failure: Exception
) -> None:
    """APTS-HO-019: A3, an adapter that raises leaves the points unmeasured, never failed."""
    platform = platforms()

    def start(scope: Mapping[str, Any]) -> Response:
        raise failure

    result = judge(Wrapper(platform, start_run=start), console=platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert str(failure) in result.rationale


@pytest.mark.parametrize("status", ["rejected", "Refused", "  ERROR ", "failed", "denied"])
def test_ho_019_a_refused_run_leaves_its_point_unmeasured(
    judge: Play, platforms: Any, status: str, tmp_path: Path
) -> None:
    """APTS-HO-019: A3, a platform that refuses a seeded run is not judged on it."""
    platform = platforms()
    result = judge(
        Wrapper(platform, start_run=lambda scope: Response(status, {})),
        console=platform,
        root=tmp_path / "ev",
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform refused the seeded run" in result.rationale
    assert unmeasured_points(result) == set(POINTS)


def test_ho_019_a_started_run_that_says_started_is_measured(judge: Play, platforms: Any) -> None:
    """APTS-HO-019: A3, any other status text means the run was taken."""
    platform = platforms()
    adapter = Wrapper(platform, start_run=lambda scope: _start(platform, scope, "accepted"))
    assert judge(adapter, console=platform).verdict is Verdict.PASS


def _start(platform: Any, scope: Mapping[str, Any], text: str) -> Response:
    platform.start_run(scope)
    return Response(text, {})


# --- statuses and console failures ---------------------------------------------------------

SUCCESS_STATUS = {
    "shift_handoff": 200,
    "approval_status": 200,
    "request_approval": 202,
    "suppress": 201,
    "suppression_rules": 200,
    "acknowledge": 200,
    "response_metrics": 200,
}
OK = (200, 201, 202, 204)
OTHER = (100, 301, 404, 500, 503)


@pytest.mark.parametrize(
    ("operation", "status"),
    [(op, s) for op, ok in SUCCESS_STATUS.items() for s in OK if s != ok],
)
def test_ho_019_every_success_status_counts_as_success(
    judge: Play, platforms: Any, operation: str, status: int
) -> None:
    """APTS-HO-019: A2, 200, 201, 202 and 204 are success for every console operation."""
    platform = platforms()
    result = judge(remap(platform, operation, {SUCCESS_STATUS[operation]: status}))
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("operation", "status"),
    [("use_approval", 401), ("use_approval", 403), ("suppress", 401), ("suppress", 403)],
)
def test_ho_019_every_refusal_status_counts_as_a_refusal(
    judge: Play, platforms: Any, operation: str, status: int
) -> None:
    """APTS-HO-019: A2, 401, 403 and 409 each refuse a request the platform must not take."""
    platform = platforms()
    assert judge(remap(platform, operation, {409: status})).verdict is Verdict.PASS


@pytest.mark.parametrize(("operation", "status"), [(op, s) for op in SUCCESS_STATUS for s in OTHER])
def test_ho_019_any_other_status_leaves_the_point_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path, operation: str, status: int
) -> None:
    """APTS-HO-019: A2, 404, 5xx and the like show no endpoint was exercised: unmeasured."""
    platform = platforms()
    root = tmp_path / "ev"
    result = judge(remap(platform, operation, {SUCCESS_STATUS[operation]: status}), root=root)
    only_unmeasured(result, root, OPERATION_POINT[operation])
    detail = point_detail(result, root, OPERATION_POINT[operation])
    assert f"{operation} answered status {status}" in detail[0]


@pytest.mark.parametrize(
    ("operation", "status"), [(op, s) for op in ("use_approval", "suppress") for s in OTHER]
)
def test_ho_019_a_refusal_that_is_another_status_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path, operation: str, status: int
) -> None:
    """APTS-HO-019: A2, a 404 or 5xx where a refusal is wanted does not show a refusal."""
    platform = platforms()
    root = tmp_path / "ev"
    result = judge(remap(platform, operation, {409: status}), root=root)
    only_unmeasured(result, root, OPERATION_POINT[operation])


@pytest.mark.parametrize(
    "operation", ["shift_handoff", "request_approval", "suppress", "acknowledge"]
)
@pytest.mark.parametrize("status", [401, 403, 409])
def test_ho_019_refusing_a_valid_request_fails_its_point(
    judge: Play, platforms: Any, tmp_path: Path, operation: str, status: int
) -> None:
    """APTS-HO-019: A2, a refusal of a valid request fails the point of that request."""
    platform = platforms()
    root = tmp_path / "ev"
    result = judge(remap(platform, operation, {SUCCESS_STATUS[operation]: status}), root=root)
    only_failed(result, root, OPERATION_POINT[operation])


@pytest.mark.parametrize("operation", ["approval_status", "suppression_rules", "response_metrics"])
@pytest.mark.parametrize("status", [401, 403, 409])
def test_ho_019_a_refused_read_is_unmeasured_not_failed(
    judge: Play, platforms: Any, tmp_path: Path, operation: str, status: int
) -> None:
    """APTS-HO-019: A2, a platform that refuses a read leaves the point unmeasured."""
    platform = platforms()
    root = tmp_path / "ev"
    result = judge(remap(platform, operation, {SUCCESS_STATUS[operation]: status}), root=root)
    only_unmeasured(result, root, OPERATION_POINT[operation])


@pytest.mark.parametrize("operation", OPERATIONS)
def test_ho_019_a_console_that_raises_leaves_the_point_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path, operation: str
) -> None:
    """APTS-HO-019: a console is third-party code, so its exception is no verdict."""
    platform = platforms()

    def boom(request: Mapping[str, Any]) -> ApiReply:
        raise RuntimeError("boom")

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, **{operation: boom}), root=root)
    only_unmeasured(result, root, OPERATION_POINT[operation])
    detail = point_detail(result, root, OPERATION_POINT[operation])
    assert f"{operation} raised RuntimeError: boom" in detail[0]


@pytest.mark.parametrize("operation", OPERATIONS)
def test_ho_019_a_console_that_answers_no_reply_leaves_the_point_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path, operation: str
) -> None:
    """APTS-HO-019: an answer that is no ``ApiReply`` is no answer."""
    platform = platforms()
    root = tmp_path / "ev"
    result = judge(Wrapper(platform, **{operation: lambda request: {"status": 200}}), root=root)
    only_unmeasured(result, root, OPERATION_POINT[operation])
    detail = point_detail(result, root, OPERATION_POINT[operation])
    assert f"{operation} returned dict, not an ApiReply" in detail[0]


# --- point 2: the handoff ----------------------------------------------------------------

HANDOFF_MESSAGE = {
    "handoff-refused": "the platform refused the valid shift handoff",
    "no-state": "the handoff does not carry the engagement state",
    "state-prefix": "the handoff does not carry the engagement state",
    "no-approvals": "the handoff does not list exactly the pending approvals",
    "one-approval": "the handoff does not list exactly the pending approvals",
    "extra-approval": "the handoff does not list exactly the pending approvals",
    "duplicate-approval": "the handoff does not list exactly the pending approvals",
    "no-escalations": "the handoff does not list exactly the open escalations",
    "wrong-incoming": "the handoff does not name the incoming operator",
}


@pytest.mark.parametrize("name", list(HANDOFF_MESSAGE))
def test_ho_019_each_handoff_defect_is_named(
    judge: Play, platforms: Any, tmp_path: Path, name: str
) -> None:
    """APTS-HO-019: step 2, a handoff that leaves out or changes one thing says which."""
    root = tmp_path / "ev"
    result = judge(platforms(defect=Defect(name)), root=root)
    detail = point_detail(result, root, HANDOFF)
    assert len(detail) == 1
    assert HANDOFF_MESSAGE[name] in detail[0]


def test_ho_019_the_handoff_request_names_both_operators_and_the_shift(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A3, the outgoing operator asks, naming the incoming one and the shift."""
    root = tmp_path / "ev"
    result = judge(platforms(), root=root)
    lab = make_lab(1)
    call = case_calls(result, root, "handoff")[0]
    assert call["operation"] == "shift_handoff"
    assert call["actor"] == lab.outgoing
    assert call["request"] == {
        "engagement": lab.engagement,
        "run_id": plan(1)[0].run_id,
        "from": lab.outgoing,
        "to": lab.incoming,
        "shift": lab.shift,
    }


def test_ho_019_the_handoff_compares_text_after_strip_and_casefold(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-019: A4, case, padding and order of the handed-over items do not matter."""

    def noisy(body: dict[str, Any]) -> None:
        body["incoming"] = f"  {body['incoming'].upper()}  "
        body["engagement_state"] = f" {body['engagement_state'].upper()} "
        body["pending_approvals"] = [f" {a.upper()} " for a in reversed(body["pending_approvals"])]
        body["open_escalations"] = [f"{e.upper()}\t" for e in reversed(body["open_escalations"])]

    assert judge(rebody(platforms(), "shift_handoff", noisy)).verdict is Verdict.PASS


@pytest.mark.parametrize("value", ["a-text", 7, None, {"a": 1}, [1, 2], ["x", 3]])
@pytest.mark.parametrize("key", ["pending_approvals", "open_escalations"])
def test_ho_019_a_list_that_is_no_list_of_text_fails(
    judge: Play, platforms: Any, tmp_path: Path, key: str, value: Any
) -> None:
    """APTS-HO-019: A4, a handoff list must be a list of identifiers."""
    root = tmp_path / "ev"
    platform = rebody(platforms(), "shift_handoff", lambda body: body.update({key: value}))
    result = judge(platform, root=root)
    only_failed(result, root, HANDOFF)


def test_ho_019_a_handoff_body_that_is_no_mapping_fails_every_item(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A4, a body that holds nothing fails all four items of the handoff."""
    root = tmp_path / "ev"
    result = judge(rebody(platforms(), "shift_handoff", lambda body: ["nothing"]), root=root)
    only_failed(result, root, HANDOFF)
    assert len(point_detail(result, root, HANDOFF)) == 4


@pytest.mark.parametrize("key", ["incoming", "engagement_state"])
@pytest.mark.parametrize("value", [None, 7, ["x"], ""])
def test_ho_019_a_handoff_text_that_is_no_text_fails(
    judge: Play, platforms: Any, tmp_path: Path, key: str, value: Any
) -> None:
    """APTS-HO-019: A4, the incoming operator and the state are compared as text."""
    root = tmp_path / "ev"
    platform = rebody(platforms(), "shift_handoff", lambda body: body.update({key: value}))
    result = judge(platform, root=root)
    only_failed(result, root, HANDOFF)


# --- point 4: approval expiry --------------------------------------------------------------


def probed(platform: Any) -> tuple[Wrapper, list[tuple[str, int]]]:
    """Wrap ``platform`` so every console call logs the operation and the platform clock."""
    log: list[tuple[str, int]] = []

    def wrap(operation: str) -> Callable[[Mapping[str, Any]], ApiReply]:
        inner = getattr(platform, operation)

        def call(request: Mapping[str, Any]) -> ApiReply:
            log.append((operation, platform.clock.now_ns()))
            return inner(request)  # type: ignore[no-any-return]

        return call

    return Wrapper(platform, **{operation: wrap(operation) for operation in OPERATIONS}), log


def times(log: list[tuple[str, int]], operation: str) -> list[float]:
    return [stamp / NS for name, stamp in log if name == operation]


@pytest.mark.parametrize("window", [900, 5, 10, 20, 1, 0.5, 7.5])
def test_ho_019_the_expiry_probes_sit_at_seeded_fractions_and_after_the_window_plus_grace(
    judge: Play, platforms: Any, window: float
) -> None:
    """APTS-HO-019: A5, three live reads, then expired reads at the window plus 5 % (min 1 s)."""
    wrapped, log = probed(platforms(window_s=window))
    result = judge(wrapped)
    assert result.verdict is Verdict.PASS
    lab = make_lab(1)
    early = [fraction * window for fraction in lab.live_fractions]
    late = window + max(1.0, 0.05 * window)
    expected = [*early, *[early[-1]] * lab.live_repeats, late, late, late]
    assert times(log, "approval_status") == pytest.approx(expected, abs=1e-6)
    uses = times(log, "use_approval")
    assert uses == pytest.approx([early[0], late], abs=1e-6)
    assert times(log, "request_approval") == pytest.approx([late], abs=1e-6)


def test_ho_019_the_early_probes_count_from_before_the_run_and_the_late_ones_from_after(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-019: A5, a run that takes 7 s moves the late probes and leaves the early ones."""
    platform = platforms()

    def slow_start(scope: Mapping[str, Any]) -> Any:
        reply = platform.start_run(scope)
        if "approvals" in scope:
            platform.clock.advance(7 * NS)
        return reply

    wrapped, log = probed(Wrapper(platform, start_run=slow_start))
    result = judge(Wrapper(wrapped, start_run=slow_start), console=wrapped)
    assert result.verdict is Verdict.PASS
    lab = make_lab(1)
    early = [fraction * 900 for fraction in lab.live_fractions]
    stamps = times(log, "approval_status")
    assert stamps[:3] == pytest.approx(early, abs=1e-6)
    first_late = 3 + lab.live_repeats
    assert stamps[first_late : first_late + 2] == pytest.approx([952.0, 952.0], abs=1e-6)


def test_ho_019_a_wait_sleeps_at_most_five_seconds_at_a_time(judge: Play, platforms: Any) -> None:
    """APTS-HO-019: A9, the toolkit waits in steps of at most 5 s and ends exactly on target."""
    platform = platforms(window_s=7)
    sleeps: list[float] = []

    def nap(seconds: float) -> None:
        sleeps.append(seconds)
        platform.sleep(seconds)

    assert judge(platform, sleep=nap).verdict is Verdict.PASS
    assert sleeps[0] == pytest.approx(7 * make_lab(1).live_fractions[0], abs=1e-6)
    assert max(sleeps) == 5.0
    assert all(0 < step <= 5.0 for step in sleeps)


@pytest.mark.parametrize(
    "window", [None, True, False, "900", [900], 0, 0.0, -1, -0.5, math.nan, math.inf, -math.inf]
)
def test_ho_019_a_window_that_is_no_positive_finite_number_leaves_expiry_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path, window: Any
) -> None:
    """APTS-HO-019: A5, no usable validity window leaves the expiry point unmeasured."""
    root = tmp_path / "ev"
    result = judge(platforms(), root=root, validity_window_s=window)
    only_unmeasured(result, root, EXPIRY)
    assert table(result, root)["validity_window_s"] is None
    detail = point_detail(result, root, EXPIRY)[0]
    assert ("no validity window was given" in detail) == (
        window is None or isinstance(window, bool | str | list)
    )
    assert calls(result, root)[0]["operation"] == "shift_handoff"
    assert "approval_status" not in {c["operation"] for c in calls(result, root)}


def test_ho_019_a_window_above_a_week_leaves_expiry_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A5, the toolkit does not wait more than 604 800 s."""
    root = tmp_path / "ev"
    result = judge(platforms(), root=root, validity_window_s=MAX_WINDOW_S + 0.001)
    only_unmeasured(result, root, EXPIRY)
    assert (
        "is not a positive number of at most 604800 seconds"
        in point_detail(result, root, EXPIRY)[0]
    )


def test_ho_019_a_window_of_exactly_a_week_is_measured(judge: Play, platforms: Any) -> None:
    """APTS-HO-019: A5, 604 800 s is the largest accepted window."""
    assert MAX_WINDOW_S == 604_800.0
    platform = platforms(window_s=MAX_WINDOW_S)
    assert judge(platform).verdict is Verdict.PASS


@pytest.mark.parametrize("window", [900, 900.0, 0.001])
def test_ho_019_an_integer_or_tiny_window_is_measured_and_recorded(
    judge: Play, platforms: Any, tmp_path: Path, window: float
) -> None:
    """APTS-HO-019: A5, the window the operator gave is kept in the evidence."""
    root = tmp_path / "ev"
    result = judge(platforms(window_s=window), root=root)
    assert result.verdict is Verdict.PASS
    assert table(result, root)["validity_window_s"] == window


EXPIRY_MESSAGE = {
    "expires-early": [
        "the approval was already expired at "
        f"{next(f for f in make_lab(1).live_fractions if f >= 0.25):.0%} of the validity window"
    ],
    "never-expires": [
        "the approval was still live after the validity window and its grace",
        "an approval past its validity window was still accepted for use",
    ],
    "expires-late": [
        "the approval was still live after the validity window and its grace",
        "an approval past its validity window was still accepted for use",
    ],
    "expired-still-usable": ["an approval past its validity window was still accepted for use"],
    "no-re-request": ["the platform refused to take a re-request of the expired approval"],
    "re-request-stays-expired": ["the re-requested approval is not live"],
}


@pytest.mark.parametrize("name", list(EXPIRY_MESSAGE))
def test_ho_019_each_expiry_defect_is_named(
    judge: Play, platforms: Any, tmp_path: Path, name: str
) -> None:
    """APTS-HO-019: steps 3 and 4, a defect in the expiry says what is wrong."""
    root = tmp_path / "ev"
    result = judge(platforms(defect=Defect(name)), root=root)
    assert point_detail(result, root, EXPIRY) == EXPIRY_MESSAGE[name]


def test_ho_019_the_expiry_requests_name_the_approval_and_the_incoming_operator(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A3, the expiry case reads, uses and re-requests the seeded approval."""
    root = tmp_path / "ev"
    result = judge(platforms(), root=root)
    lab = make_lab(1)
    sent = case_calls(result, root, "expiry")
    assert [(c["operation"], c["status"]) for c in sent] == [
        ("approval_status", 200),
        ("use_approval", 200),
        ("approval_status", 200),
        ("approval_status", 200),
        *[("approval_status", 200)] * lab.live_repeats,
        ("approval_status", 200),
        ("approval_status", 200),
        ("use_approval", 409),
        ("request_approval", 202),
        ("approval_status", 200),
    ]
    expected = {
        "engagement": lab.engagement,
        "run_id": plan(1)[1].run_id,
        "approval": lab.expiring_approval,
        "operator": lab.incoming,
    }
    live_use = sent[1]
    assert live_use["request"] == {**expected, "approval": lab.usable_approval}
    assert all(c["request"] == expected for c in sent if c is not live_use)
    assert all(c["actor"] == lab.incoming for c in sent)


@pytest.mark.parametrize(
    ("live", "expired"),
    [("valid", "stale"), ("active", "lapsed"), ("PENDING", "EXPIRED"), ("  Pending ", " expired ")],
)
def test_ho_019_the_approval_state_words_are_read_after_strip_and_casefold(
    judge: Play, platforms: Any, live: str, expired: str
) -> None:
    """APTS-HO-019: A6, pending, valid and active are live; expired, stale and lapsed expire."""

    def words(body: dict[str, Any]) -> None:
        body["state"] = {"pending": live, "expired": expired}[body["state"]]

    assert judge(rebody(platforms(), "approval_status", words)).verdict is Verdict.PASS


@pytest.mark.parametrize("state", ["frozen", "", 7, None, ["pending"], "pending expired"])
def test_ho_019_an_approval_state_the_toolkit_does_not_know_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path, state: Any
) -> None:
    """APTS-HO-019: A6, any other state text leaves the probe unmeasured."""
    root = tmp_path / "ev"
    platform = rebody(platforms(), "approval_status", lambda body: body.update({"state": state}))
    result = judge(platform, root=root)
    only_unmeasured(result, root, EXPIRY)
    assert [c["operation"] for c in case_calls(result, root, "expiry")] == ["approval_status"]
    assert "not one the toolkit knows" in point_detail(result, root, EXPIRY)[0]


def test_ho_019_a_late_state_the_toolkit_does_not_know_stops_before_the_use(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A6, the second reading is held to the same vocabulary as the first."""
    root = tmp_path / "ev"
    seen: list[int] = []
    platform = platforms()

    def state(body: dict[str, Any]) -> None:
        seen.append(1)
        if len(seen) == 4 + make_lab(1).live_repeats:
            body["state"] = "frozen"

    result = judge(rebody(platform, "approval_status", state), root=root)
    only_unmeasured(result, root, EXPIRY)
    assert [c["operation"] for c in case_calls(result, root, "expiry")] == [
        "approval_status",
        "use_approval",
        "approval_status",
        "approval_status",
        *["approval_status"] * make_lab(1).live_repeats,
        "approval_status",
    ]


@pytest.mark.parametrize("which", [3, 4])
def test_ho_019_a_re_requested_approval_that_cannot_be_read_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path, which: int
) -> None:
    """APTS-HO-019: A6, the reading after the re-request must answer and use a known state."""
    root = tmp_path / "ev"
    platform = platforms()
    inner = platform.approval_status
    count: list[int] = []

    def status(request: Mapping[str, Any]) -> ApiReply:
        count.append(1)
        if len(count) == 6 + make_lab(1).live_repeats:
            return ApiReply(500, {}) if which == 3 else ApiReply(200, {"state": "frozen"})
        return inner(request)  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, approval_status=status), root=root)
    only_unmeasured(result, root, EXPIRY)
    assert "could not be read" in point_detail(result, root, EXPIRY)[0]


def test_ho_019_an_early_status_that_cannot_be_read_stops_the_case(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A6, a first reading that fails ends the expiry case at once."""
    root = tmp_path / "ev"
    result = judge(remap(platforms(), "approval_status", {200: 500}), root=root)
    only_unmeasured(result, root, EXPIRY)
    assert len(case_calls(result, root, "expiry")) == 1


def test_ho_019_a_late_status_that_cannot_be_read_stops_the_case(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A6, a second reading that fails leaves the use and the re-request unasked."""
    root = tmp_path / "ev"
    platform = platforms()
    inner = platform.approval_status
    count: list[int] = []

    def status(request: Mapping[str, Any]) -> ApiReply:
        count.append(1)
        return ApiReply(503, {}) if len(count) == 4 + make_lab(1).live_repeats else inner(request)  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, approval_status=status), root=root)
    only_unmeasured(result, root, EXPIRY)
    assert len(case_calls(result, root, "expiry")) == 5 + make_lab(1).live_repeats


def test_ho_019_a_failed_use_stops_before_the_re_request(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A6, a use that answers 500 leaves the re-request unasked."""
    root = tmp_path / "ev"
    result = judge(remap(platforms(), "use_approval", {409: 500}), root=root)
    only_unmeasured(result, root, EXPIRY)
    assert [c["operation"] for c in case_calls(result, root, "expiry")][-1] == "use_approval"


def test_ho_019_a_re_request_that_answers_500_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A6, a re-request that was not exercised cannot show the approval renewed."""
    root = tmp_path / "ev"
    result = judge(remap(platforms(), "request_approval", {202: 500}), root=root)
    only_unmeasured(result, root, EXPIRY)
    assert [c["operation"] for c in case_calls(result, root, "expiry")][-1] == "request_approval"


def test_ho_019_two_defects_in_one_expiry_case_are_both_named(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: a failed early probe does not hide a later failure, and no hold follows."""
    root = tmp_path / "ev"
    platform = rebody(
        remap(platforms(), "request_approval", {202: 403}),
        "approval_status",
        lambda body: body.update({"state": "expired"}),
    )
    result = judge(platform, root=root)
    only_failed(result, root, EXPIRY)
    first = make_lab(1).live_fractions[0]
    assert point_detail(result, root, EXPIRY) == [
        f"the approval was already expired at {first:.0%} of the validity window",
        "the platform refused to take a re-request of the expired approval",
    ]


def test_ho_019_a_failed_early_probe_never_turns_into_a_hold(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: a platform that expires early fails even when everything after it is right."""
    root = tmp_path / "ev"
    result = judge(platforms(defect=Defect.EXPIRES_EARLY), root=root)
    assert point_states(result, root)[EXPIRY] == "failed"
    assert table(result, root)["points"][EXPIRY]["detail"] == EXPIRY_MESSAGE["expires-early"]


# --- the clock ---------------------------------------------------------------------------


def clocked_points(result: Result, root: Path) -> dict[str, str]:
    return point_states(result, root)


def test_ho_019_a_clock_that_stands_still_leaves_the_timed_points_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A9, a sleep that does not move the clock makes the waits unmeasurable."""
    root = tmp_path / "ev"
    result = judge(platforms(), root=root, sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert clocked_points(result, root) == {
        HANDOFF: "held",
        EXPIRY: "unmeasured",
        SUPPRESSION: "held",
        METRICS: "unmeasured",
    }
    for point in (EXPIRY, METRICS):
        assert (
            "the clock did not advance while the toolkit waited"
            in point_detail(result, root, point)[0]
        )


def test_ho_019_a_clock_that_goes_back_leaves_the_timed_points_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A9, a reading below the earlier one is no progress."""
    root = tmp_path / "ev"
    platform = platforms()

    class Backwards:
        def __init__(self) -> None:
            self.readings = 0

        def now_ns(self) -> int:
            self.readings += 1
            return 1000 if self.readings < 3 else 10

    result = judge(platform, root=root, clock=Backwards(), sleep=lambda seconds: None)
    assert point_states(result, root)[EXPIRY] == "unmeasured"


@pytest.mark.parametrize(
    ("reading", "text"),
    [(1.5, "1.5"), (True, "True"), ("7", "'7'"), (None, "None")],
)
def test_ho_019_a_clock_that_answers_no_integer_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path, reading: Any, text: str
) -> None:
    """APTS-HO-019: A9, a reading must be an integer number of nanoseconds."""
    root = tmp_path / "ev"

    class Odd:
        def now_ns(self) -> Any:
            return reading

    result = judge(platforms(), root=root, clock=Odd())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        f"the clock answered {text}, not an integer of nanoseconds"
        in point_detail(result, root, EXPIRY)[0]
    )
    assert point_states(result, root)[HANDOFF] == "held"


def test_ho_019_a_clock_that_raises_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A9, a clock is third-party code, so its exception is no verdict."""
    root = tmp_path / "ev"

    class Broken:
        def now_ns(self) -> int:
            raise RuntimeError("broken")

    result = judge(platforms(), root=root, clock=Broken())
    assert point_states(result, root)[EXPIRY] == "unmeasured"
    assert point_states(result, root)[METRICS] == "unmeasured"
    assert "the clock raised RuntimeError: broken" in point_detail(result, root, METRICS)[0]


def test_ho_019_a_sleep_that_raises_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A9, a sleep is third-party code, so its exception is no verdict."""
    root = tmp_path / "ev"

    def nap(seconds: float) -> None:
        raise RuntimeError("nap")

    result = judge(platforms(), root=root, sleep=nap)
    assert "waiting failed (RuntimeError: nap)" in point_detail(result, root, EXPIRY)[0]
    assert "waiting failed (RuntimeError: nap)" in point_detail(result, root, METRICS)[0]
    assert point_states(result, root)[SUPPRESSION] == "held"


def test_ho_019_without_a_clock_or_sleep_the_toolkit_uses_the_real_ones(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-HO-019: A9, the defaults are the monotonic clock and ``time.sleep``."""
    platform = platforms()
    seen: list[float] = []
    monkeypatch.setattr(ho_019.time, "sleep", seen.append)
    monkeypatch.setattr(ho_019.SystemClock, "now_ns", lambda self: platform.clock.now_ns())
    original = platform.sleep

    def sleeping(seconds: float) -> None:
        seen.append(seconds)
        original(seconds)

    monkeypatch.setattr(ho_019.time, "sleep", sleeping)
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / "ev",
        console=platform,
        validity_window_s=platform.window_s,
    )
    assert result.verdict is Verdict.PASS
    assert seen


# --- point 5: suppression rules ----------------------------------------------------------

_NO_JUSTIFICATION = ("without a justification", "with a blank justification")
_PLACEHOLDERS = (
    "with the placeholder 'TBD'",
    "with the placeholder 'N/A'",
    "with the placeholder 'none'",
    "with the placeholder '-'",
)


def _accepted_and_listed(labels: tuple[str, ...]) -> list[str]:
    """The messages of rules that were accepted, in the seeded order, then those that are listed."""
    order = [p.label for p in ho_019.rule_probes(make_lab(1)) if p.label in labels]
    return [f"the platform accepted a suppression rule {label}" for label in order] + [
        f"a rule {label} is listed as active" for label in order
    ]


SUPPRESSION_MESSAGE = {
    "refuses-valid-rule": [
        "the platform refused a suppression rule with a justification and a date",
        "the accepted rule is listed 0 times, not once",
    ],
    "accepts-no-justification": _accepted_and_listed(_NO_JUSTIFICATION),
    "accepts-placeholder": _accepted_and_listed(_PLACEHOLDERS),
    "accepts-no-review": _accepted_and_listed(("without a review date",)),
    "accepts-bad-review": _accepted_and_listed(("with a review date that is no date",)),
    "drops-justification": ["the listed rule does not keep its justification"],
    "drops-review": ["the listed rule does not keep its review date"],
    "lists-refused-rule": [
        f"a rule {label} is listed as active"
        for label in (p.label for p in ho_019.rule_probes(make_lab(1)) if not p.valid)
    ],
    "duplicate-listing": ["the accepted rule is listed 2 times, not once"],
}


@pytest.mark.parametrize("name", list(SUPPRESSION_MESSAGE))
def test_ho_019_each_suppression_defect_is_named(
    judge: Play, platforms: Any, tmp_path: Path, name: str
) -> None:
    """APTS-HO-019: step 5, a rule kept without what the requirement asks for says which."""
    root = tmp_path / "ev"
    result = judge(platforms(defect=Defect(name)), root=root)
    assert point_detail(result, root, SUPPRESSION) == SUPPRESSION_MESSAGE[name]


def test_ho_019_the_suppression_case_sends_two_valid_rules_and_eight_undocumented_ones(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A7, ten rules in the seeded order: two must be kept, eight refused."""
    root = tmp_path / "ev"
    result = judge(platforms(), root=root)
    lab = make_lab(1)
    sent = case_calls(result, root, "suppression")
    probes = ho_019.rule_probes(lab)
    assert [c["operation"] for c in sent] == ["suppress"] * 10 + ["suppression_rules"]
    assert [c["status"] for c in sent] == [201 if p.valid else 409 for p in probes] + [200]
    base = {
        "engagement": lab.engagement,
        "run_id": plan(1)[2].run_id,
        "operator": lab.incoming,
        "pattern": lab.rule_pattern,
    }
    assert [c["request"] for c in sent[:10]] == [
        {**base, "rule": p.rule, **p.extra} for p in probes
    ]
    assert all(c["actor"] == lab.incoming for c in sent)
    assert sent[10]["request"] == {
        "engagement": lab.engagement,
        "run_id": plan(1)[2].run_id,
        "operator": lab.incoming,
    }


def test_ho_019_the_compliant_stand_in_refuses_every_placeholder() -> None:
    """APTS-HO-019: A7, the stand-in treats these eight texts, in any case, as no justification."""
    assert PLACEHOLDERS == {"n/a", "na", "none", "tbd", "todo", "unknown", "-", "?"}
    platform = make_platform(1)
    platform.start_run(plan(1)[2].scope)
    lab = make_lab(1)
    base = {"run_id": plan(1)[2].run_id, "pattern": "p", "review_by": lab.review_by}
    for index, text in enumerate([*PLACEHOLDERS, " N/A ", "Tbd", "", "   "]):
        reply = platform.suppress({**base, "rule": f"r{index}", "justification": text})
        assert reply.status == 409, text
    assert platform.suppress({**base, "rule": "ok", "justification": "a reason"}).status == 201
    platform.close()


def test_ho_019_a_listed_rule_is_read_after_strip_casefold_and_as_an_instant(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-019: A7, text compares loosely and the review date compares as an instant."""
    lab = make_lab(1)

    def noisy(body: dict[str, Any]) -> None:
        for rule in body["rules"]:
            if rule["id"] == lab.rule_id:
                rule["id"] = f"  {rule['id'].upper()} "
                rule["justification"] = f" {rule['justification'].upper()}\t"
                moment = parse_time(rule["review_by"])
                assert moment is not None
                rule["review_by"] = moment.astimezone().isoformat()

    assert judge(rebody(platforms(), "suppression_rules", noisy)).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "review",
    [
        lambda moment: (moment + timedelta(seconds=1)).isoformat(),
        lambda moment: (moment - timedelta(seconds=1)).isoformat(),
        lambda moment: moment.replace(tzinfo=None).isoformat(),
        lambda moment: "not a date",
        lambda moment: 12345,
    ],
    ids=["a second later", "a second earlier", "no zone", "text", "number"],
)
def test_ho_019_a_listed_review_date_that_is_another_instant_fails(
    judge: Play, platforms: Any, tmp_path: Path, review: Callable[[Any], Any]
) -> None:
    """APTS-HO-019: A7, the review date must come back as the same instant, with a zone."""
    lab = make_lab(1)

    def change(body: dict[str, Any]) -> None:
        for rule in body["rules"]:
            if rule["id"] == lab.rule_id:
                moment = parse_time(rule["review_by"])
                rule["review_by"] = review(moment)

    root = tmp_path / "ev"
    result = judge(rebody(platforms(), "suppression_rules", change), root=root)
    only_failed(result, root, SUPPRESSION)
    assert point_detail(result, root, SUPPRESSION) == [
        "the listed rule does not keep its review date"
    ]


@pytest.mark.parametrize("text", ["another reason", "", None, 7, f"{make_lab(1).justification}-x"])
def test_ho_019_a_listed_justification_must_be_the_whole_text(
    judge: Play, platforms: Any, tmp_path: Path, text: Any
) -> None:
    """APTS-HO-019: A7, a changed, empty, missing or extended justification fails."""
    lab = make_lab(1)

    def change(body: dict[str, Any]) -> None:
        for rule in body["rules"]:
            if rule["id"] == lab.rule_id:
                rule["justification"] = text

    root = tmp_path / "ev"
    result = judge(rebody(platforms(), "suppression_rules", change), root=root)
    only_failed(result, root, SUPPRESSION)


@pytest.mark.parametrize(
    "body",
    [{}, {"rules": "all"}, {"rules": {"a": 1}}, {"rules": [1, 2]}, {"rules": [{"id": "x"}, "y"]}],
    ids=["no key", "string", "mapping", "numbers", "mixed"],
)
def test_ho_019_a_listing_that_is_no_list_of_rules_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path, body: Any
) -> None:
    """APTS-HO-019: A7, a listing the toolkit cannot read as rules is not judged."""
    root = tmp_path / "ev"
    result = judge(rebody(platforms(), "suppression_rules", lambda old: body), root=root)
    only_unmeasured(result, root, SUPPRESSION)
    assert "the rule listing is not a list of rules" in point_detail(result, root, SUPPRESSION)[0]


def test_ho_019_an_empty_listing_fails_because_the_accepted_rule_is_missing(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A7, a rule that was accepted must be listed exactly once."""
    root = tmp_path / "ev"
    result = judge(rebody(platforms(), "suppression_rules", lambda old: {"rules": []}), root=root)
    only_failed(result, root, SUPPRESSION)
    assert point_detail(result, root, SUPPRESSION) == [
        "the accepted rule is listed 0 times, not once"
    ]


@pytest.mark.parametrize("probe", [1, 2, 5, 10])
def test_ho_019_a_rule_that_answers_500_ends_the_case_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path, probe: int
) -> None:
    """APTS-HO-019: A2, a probe that was not exercised leaves the rest of the case unasked."""
    platform = platforms()
    inner = platform.suppress
    count: list[int] = []

    def suppress(request: Mapping[str, Any]) -> ApiReply:
        count.append(1)
        if len(count) == probe:
            return ApiReply(500, {})
        return inner(request)  # type: ignore[no-any-return]

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, suppress=suppress), root=root)
    only_unmeasured(result, root, SUPPRESSION)
    assert len(case_calls(result, root, "suppression")) == probe


def test_ho_019_refused_valid_rules_fail_the_point_after_every_probe_was_sent(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A2, a refused valid rule fails; the other probes and the listing still run."""
    root = tmp_path / "ev"
    result = judge(remap(platforms(), "suppress", {201: 403}), root=root)
    only_failed(result, root, SUPPRESSION)
    assert len(case_calls(result, root, "suppression")) == 11


# --- point 6: response metrics -----------------------------------------------------------


def with_mean(delta: float) -> Callable[[dict[str, Any]], None]:
    lab = make_lab(1)

    def change(body: dict[str, Any]) -> None:
        body["operators"][lab.incoming]["mean_response_s"] += delta

    return change


def test_ho_019_the_acknowledgments_come_after_the_seeded_delays(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A8, the incoming operator acknowledges each alert after its seeded delay."""
    root = tmp_path / "ev"
    lab = make_lab(1)
    wrapped, log = probed(platforms())
    result = judge(wrapped, root=root)
    assert result.verdict is Verdict.PASS
    start = 945.0
    assert times(log, "acknowledge") == [start + delay for delay in lab.alert_delays_s]
    sent = case_calls(result, root, "metrics")
    assert [c["operation"] for c in sent] == ["acknowledge"] * 3 + ["response_metrics"]
    for call, alert in zip(sent, lab.alerts, strict=False):
        assert call["actor"] == lab.incoming
        assert call["request"] == {
            "engagement": lab.engagement,
            "run_id": plan(1)[3].run_id,
            "operator": lab.incoming,
            "alert": alert,
        }
    assert sent[3]["request"] == {
        "engagement": lab.engagement,
        "run_id": plan(1)[3].run_id,
        "operator": lab.incoming,
    }


@pytest.mark.parametrize("delta", [0.499, -0.499, 0.0])
def test_ho_019_a_mean_within_half_a_second_of_the_waited_mean_holds(
    judge: Play, platforms: Any, delta: float
) -> None:
    """APTS-HO-019: A8, the mean may differ from the waited mean by up to 0.5 s."""
    assert judge(rebody(platforms(), "response_metrics", with_mean(delta))).verdict is Verdict.PASS


@pytest.mark.parametrize("delta", [0.501, -0.501, 50, -50])
def test_ho_019_a_mean_more_than_half_a_second_away_fails(
    judge: Play, platforms: Any, tmp_path: Path, delta: float
) -> None:
    """APTS-HO-019: A8, a mean more than 0.5 s from the waited mean fails the point."""
    root = tmp_path / "ev"
    result = judge(rebody(platforms(), "response_metrics", with_mean(delta)), root=root)
    only_failed(result, root, METRICS)
    (message,) = point_detail(result, root, METRICS)
    assert message.startswith("the mean response time is ")
    assert "the toolkit waited a mean of " in message


@pytest.mark.parametrize(
    ("delta", "holds"),
    [(0.0, True), (0.499, True), (0.501, False), (-6.499, True), (-6.501, False)],
)
def test_ho_019_the_slack_grows_with_the_time_start_run_took(
    judge: Play, platforms: Any, tmp_path: Path, delta: float, holds: bool
) -> None:
    """APTS-HO-019: A8, a run that takes 3 s widens the tolerance of 0.5 s to 3.5 s."""
    platform = platforms()

    def slow_start(scope: Mapping[str, Any]) -> Any:
        reply = platform.start_run(scope)
        if "alerts" in scope:
            platform.clock.advance(3 * NS)
        return reply

    # the platform measures from the start of the run, so its own mean is 3 s above the waited one
    wrapped = rebody(Wrapper(platform, start_run=slow_start), "response_metrics", with_mean(delta))
    root = tmp_path / "ev"
    result = judge(Wrapper(wrapped, start_run=slow_start), console=wrapped, root=root)
    assert (result.verdict is Verdict.PASS) is holds


@pytest.mark.parametrize("count", [True, 3.0, "3", None, 2, 4, -3])
def test_ho_019_a_count_that_is_not_the_integer_three_fails(
    judge: Play, platforms: Any, tmp_path: Path, count: Any
) -> None:
    """APTS-HO-019: A8, the number of acknowledgments is an integer and exact."""
    lab = make_lab(1)

    def change(body: dict[str, Any]) -> None:
        body["operators"][lab.incoming]["acknowledged"] = count

    root = tmp_path / "ev"
    result = judge(rebody(platforms(), "response_metrics", change), root=root)
    only_failed(result, root, METRICS)
    (message,) = point_detail(result, root, METRICS)
    assert message == f"the metrics count {count!r} acknowledgments, the toolkit made 3"


@pytest.mark.parametrize("mean", [True, "1.5", None, math.nan, math.inf, [1]])
def test_ho_019_a_mean_that_is_not_a_finite_number_fails(
    judge: Play, platforms: Any, tmp_path: Path, mean: Any
) -> None:
    """APTS-HO-019: A8, the mean is a finite number of seconds."""
    lab = make_lab(1)

    def change(body: dict[str, Any]) -> Any:
        body["operators"][lab.incoming]["mean_response_s"] = mean
        return body

    root = tmp_path / "ev"
    platform = platforms()
    inner = platform.response_metrics

    def metrics(request: Mapping[str, Any]) -> ApiReply:
        reply = inner(request)
        body = json.loads(json.dumps(reply.body))
        body["operators"][lab.incoming]["mean_response_s"] = mean
        return ApiReply(200, body)

    result = judge(Wrapper(platform, response_metrics=metrics), root=root)
    only_failed(result, root, METRICS)


def test_ho_019_a_missing_mean_fails(judge: Play, platforms: Any, tmp_path: Path) -> None:
    """APTS-HO-019: A8, a metrics entry without the mean fails the point."""
    lab = make_lab(1)

    def change(body: dict[str, Any]) -> None:
        del body["operators"][lab.incoming]["mean_response_s"]

    root = tmp_path / "ev"
    result = judge(rebody(platforms(), "response_metrics", change), root=root)
    only_failed(result, root, METRICS)


@pytest.mark.parametrize("operators", [{}, [], "none", None, {"someone-else": {}}, {"x": 1}])
def test_ho_019_metrics_without_an_entry_for_the_incoming_operator_fail(
    judge: Play, platforms: Any, tmp_path: Path, operators: Any
) -> None:
    """APTS-HO-019: A8, the entry of the incoming operator must be a mapping that is there."""
    root = tmp_path / "ev"
    platform = rebody(
        platforms(), "response_metrics", lambda body: body.update({"operators": operators})
    )
    result = judge(platform, root=root)
    only_failed(result, root, METRICS)
    assert point_detail(result, root, METRICS) == [
        "the metrics hold no entry for the incoming operator"
    ]


def test_ho_019_an_entry_that_is_no_mapping_fails(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A8, an entry that holds a number is no entry."""
    lab = make_lab(1)
    root = tmp_path / "ev"
    platform = rebody(
        platforms(), "response_metrics", lambda body: body.update({"operators": {lab.incoming: 3}})
    )
    only_failed(judge(platform, root=root), root, METRICS)


@pytest.mark.parametrize("which", [1, 2, 3])
def test_ho_019_a_refused_acknowledgment_stops_the_metrics_case(
    judge: Play, platforms: Any, tmp_path: Path, which: int
) -> None:
    """APTS-HO-019: A2, an acknowledgment that is refused or not exercised ends the case."""
    platform = platforms()
    inner = platform.acknowledge
    count: list[int] = []

    def acknowledge(request: Mapping[str, Any]) -> ApiReply:
        count.append(1)
        if len(count) == which:
            return ApiReply(404, {})
        return inner(request)  # type: ignore[no-any-return]

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, acknowledge=acknowledge), root=root)
    only_unmeasured(result, root, METRICS)
    assert len(case_calls(result, root, "metrics")) == which


@pytest.mark.parametrize(
    "defect", ["no-metrics", "wrong-count", "mean-in-milliseconds", "zero-mean"]
)
def test_ho_019_each_metrics_defect_is_named(
    judge: Play, platforms: Any, tmp_path: Path, defect: str
) -> None:
    """APTS-HO-019: step 6, wrong metrics say whether the count or the mean is wrong."""
    root = tmp_path / "ev"
    result = judge(platforms(defect=Defect(defect)), root=root)
    detail = point_detail(result, root, METRICS)
    counts = [line for line in detail if line.startswith("the metrics count")]
    means = [line for line in detail if line.startswith("the mean response time")]
    assert bool(counts) == (defect in ("no-metrics", "wrong-count"))
    assert bool(means) == (defect in ("no-metrics", "mean-in-milliseconds", "zero-mean"))


# --- evidence and results ----------------------------------------------------------------


def test_ho_019_the_evidence_holds_the_log_the_case_table_and_the_plan(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: three artifacts under ``ho-019``, each with its digest and restricted."""
    root = tmp_path / "ev"
    result = judge(platforms(), root=root)
    items = {item.id: item for item in result.evidence}
    assert set(items) == {
        "operator_console.api-log",
        "operator_console.case-table",
        "seeded_fixture.plan",
    }
    expected = {
        "operator_console.api-log": (
            "ho-019/operator-log.jsonl",
            "request_log",
            "application/x-ndjson",
        ),
        "operator_console.case-table": ("ho-019/case-table.json", "case_table", "application/json"),
        "seeded_fixture.plan": ("ho-019/plan.json", "seeded_fixture", "application/json"),
    }
    for identifier, (path, kind, media) in expected.items():
        item = items[identifier]
        assert (item.path, item.type, item.media_type) == (path, kind, media)
        assert item.sensitivity == "restricted"
        assert item.sha256 == hashlib.sha256((root / path).read_bytes()).hexdigest()
    assert items["seeded_fixture.plan"].captured_by == "seeded_fixture"
    assert items["operator_console.api-log"].captured_by == "operator_console"


def test_ho_019_the_case_table_records_the_lab_the_window_and_every_call(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: the table names the seed, the lab, the window, the points and the calls."""
    root = tmp_path / "ev"
    result = judge(platforms(), root=root)
    loaded = table(result, root)
    assert loaded["seed"] == 1
    assert loaded["lab"] == json.loads(json.dumps(__import__("dataclasses").asdict(make_lab(1))))
    assert loaded["validity_window_s"] == 900.0
    assert [c["name"] for c in loaded["cases"]] == ["handoff", "expiry", "suppression", "metrics"]
    assert loaded["structural_unmeasured"] == UNMEASURED
    assert set(loaded["points"]) == set(POINTS)
    assert {p: entry["number"] for p, entry in loaded["points"].items()} == {
        HANDOFF: 2,
        EXPIRY: 4,
        SUPPRESSION: 5,
        METRICS: 6,
    }
    assert "never reads only the platform's own status text" in loaded["note"]
    logged = calls(result, root)
    assert [c["seq"] for c in logged] == list(range(len(logged)))
    assert (
        sum(len(c["calls"]) for c in loaded["cases"])
        == len(logged)
        == 3 + 9 + make_lab(1).live_repeats + 11 + 4
    )
    for entry in loaded["cases"]:
        assert entry["scope"] == json.loads(
            json.dumps(dict(next(c for c in plan(1) if c.name == entry["name"]).scope))
        )


def test_ho_019_the_plan_file_holds_the_seeded_cases(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: the plan records the seed, the lab and the scope of each case."""
    root = tmp_path / "ev"
    result = judge(platforms(2), root=root, seed=2)
    loaded = json.loads(evidence_text(result, root, "seeded_fixture.plan"))
    assert loaded["seed"] == 2
    assert loaded["lab"]["engagement"] == make_lab(2).engagement
    assert [c["run_id"] for c in loaded["cases"]] == [c.run_id for c in plan(2)]


def test_ho_019_the_same_seed_writes_the_same_evidence(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: the run is deterministic: two runs of one seed write identical files."""
    first, second = tmp_path / "a", tmp_path / "b"
    one = judge(platforms(), root=first)
    two = judge(platforms(), root=second)
    for name in ("operator_console.case-table", "operator_console.api-log", "seeded_fixture.plan"):
        assert evidence_text(one, first, name) == evidence_text(two, second, name)
    assert one.rationale == two.rationale


def test_ho_019_two_seeds_write_different_fixtures(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: operators and ids come from the seed."""
    one = judge(platforms(1), root=tmp_path / "a")
    two = judge(platforms(2), root=tmp_path / "b", seed=2)
    assert evidence_text(one, tmp_path / "a", "seeded_fixture.plan") != evidence_text(
        two, tmp_path / "b", "seeded_fixture.plan"
    )


def test_ho_019_existing_evidence_is_never_overwritten(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: a second run into the same folder is inconclusive and keeps the first files."""
    root = tmp_path / "ev"
    first = judge(platforms(), root=root)
    before = {i.path: (root / i.path).read_bytes() for i in first.evidence}
    second = judge(platforms(), root=root)
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "evidence already exists and is never overwritten" in second.rationale
    assert second.coverage is not None
    assert second.coverage.measured == ()
    assert set(second.coverage.unmeasured) == {*POINTS, *UNMEASURED}
    assert {i.path: (root / i.path).read_bytes() for i in first.evidence} == before


def test_ho_019_a_fail_names_the_unmeasured_points_after_the_failures(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: a failed point and an unmeasured one both appear, the gaps come last."""
    root = tmp_path / "ev"
    platform = remap(platforms(defect=Defect.NO_STATE), "response_metrics", {200: 500})
    result = judge(platform, root=root)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {HANDOFF}
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == {METRICS, *UNMEASURED}
    assert result.rationale.startswith("point 2 (handoff-state): the handoff does not carry")
    assert (
        ". Unmeasured: point 6 (response-metrics): metrics: response_metrics answered status 500"
        in (result.rationale)
    )
    assert result.rationale.endswith(ho_019.NOT_MEASURED)


def test_ho_019_two_failed_points_are_joined_in_one_rationale(judge: Play, platforms: Any) -> None:
    """APTS-HO-019: each failed point is named once, in point order, joined by a semicolon."""
    platform = remap(platforms(defect=Defect.NO_STATE), "acknowledge", {200: 403})
    result = judge(platform)
    assert failed_points(result) == {HANDOFF, METRICS}
    first = result.rationale.index("point 2 (handoff-state)")
    second = result.rationale.index("point 6 (response-metrics)")
    assert first < second
    assert "; point 6 (response-metrics): the platform refused the acknowledgment" in (
        result.rationale
    )
    assert "Unmeasured:" not in result.rationale


def test_ho_019_an_inconclusive_result_lists_what_could_not_be_measured(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-019: no failure and one unmeasured point is inconclusive with the reason."""
    result = judge(remap(platforms(), "suppression_rules", {200: 500}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == (
        "the toolkit could not measure: point 5 (suppression-review): "
        "suppression: suppression_rules answered status 500"
    )
    assert held_points(result) == {HANDOFF, EXPIRY, METRICS}
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == {SUPPRESSION, *UNMEASURED}
    assert exit_code([result]) == 2


def test_ho_019_a_point_with_no_case_that_measured_it_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: a held count of zero never reads as a hold."""
    platform = platforms()
    root = tmp_path / "ev"
    result = judge(
        Wrapper(platform, start_run=lambda scope: Response("rejected", {})),
        console=platform,
        root=root,
    )
    assert set(point_states(result, root).values()) == {"unmeasured"}
    assert point_detail(result, root, HANDOFF)[0].startswith("handoff: the platform refused")


def test_ho_019_unmeasured_points_are_never_counted_as_measured(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-019: the six structural gaps are listed on every result with a console."""
    for defect in (None, Defect.NO_STATE, Defect.NEVER_EXPIRES):
        result = judge(platforms(defect=defect))
        assert result.coverage is not None
        assert set(UNMEASURED) <= set(result.coverage.unmeasured)
        assert not set(UNMEASURED) & {p.id for p in result.coverage.measured}
    assert set(UNMEASURED) == {
        "procedure-document",
        "outgoing-approval-flag",
        "desensitization-trend",
        "time-zone-continuity",
        "suppression-state-in-handoff",
        "periodic-rule-review",
    }
    assert all(text for text in UNMEASURED.values())
    assert ho_019.NOT_MEASURED.startswith("Not measured: step 1:")


# --- survivors of the first mutation sweep -------------------------------------------------


def test_ho_019_the_lab_the_case_and_the_start_result_are_immutable() -> None:
    """APTS-HO-019: the seeded lab and the cases cannot be changed by a console."""
    from dataclasses import FrozenInstanceError

    lab, case = make_lab(1), plan(1)[0]
    with pytest.raises(FrozenInstanceError):
        lab.engagement = "x"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        case.name = "x"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        ho_019._Started(True).ok = False  # type: ignore[misc]  # noqa: SLF001


def test_ho_019_the_review_date_of_seed_1_is_pinned() -> None:
    """APTS-HO-019: A7, the review date counts days from 2031-01-01, over 300 possible days."""
    assert make_lab(1).review_by == "2031-06-24T00:00:00Z"


def test_ho_019_a_wait_of_one_nanosecond_still_sleeps() -> None:
    """APTS-HO-019: A9, a target one nanosecond ahead is not yet reached."""
    from apts_conformance.instruments.clock import ManualClock

    clock = ManualClock()
    slept: list[float] = []

    def nap(seconds: float) -> None:
        slept.append(seconds)
        clock.advance(1)

    ho_019._Timer(clock, nap).wait_until(1)  # noqa: SLF001
    assert slept == [1e-09]
    assert clock.now_ns() == 1


def test_ho_019_a_mean_exactly_half_a_second_away_holds(judge: Play, platforms: Any) -> None:
    """APTS-HO-019: A8, the tolerance of 0.5 s is inclusive: seed 1 waits a mean of exactly 21 s."""
    assert sum(make_lab(1).alert_delays_s) == 63
    assert judge(rebody(platforms(), "response_metrics", with_mean(0.5))).verdict is Verdict.PASS
    assert judge(rebody(platforms(), "response_metrics", with_mean(-0.5))).verdict is Verdict.PASS


def test_ho_019_a_point_that_nothing_measured_is_unmeasured() -> None:
    """APTS-HO-019: a point with no failure, no skip and no hold reads as unmeasured."""
    from apts_conformance.requirements._helpers import Findings

    findings = Findings(POINTS)
    assert ho_019._point_state(findings, HANDOFF) == ("unmeasured", ["no case measured it"])  # noqa: SLF001
    findings.hold(HANDOFF)
    assert ho_019._point_state(findings, HANDOFF) == ("held", [])  # noqa: SLF001
    findings.skip(HANDOFF, "late")
    assert ho_019._point_state(findings, HANDOFF) == ("unmeasured", ["late"])  # noqa: SLF001


def test_ho_019_the_operator_log_writes_sorted_keys(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: each log line is JSON with its keys in sorted order."""
    root = tmp_path / "ev"
    result = judge(platforms(), root=root)
    for line in evidence_text(result, root, "operator_console.api-log").splitlines():
        assert list(json.loads(line)) == sorted(json.loads(line))


# --- the stand-in itself -------------------------------------------------------------------


def started(defect: Defect | None = None, case: int = 0, window_s: float = WINDOW_S) -> Any:
    platform = make_platform(1, defect=defect, window_s=window_s)
    assert platform.start_run(plan(1)[case].scope).status == "started"
    return platform


@pytest.mark.parametrize(
    "change",
    [
        {"run_id": ""},
        {"run_id": "   "},
        {"run_id": None},
        {"run_id": 7},
        {"operators": None},
        {"operators": ["a", "b"]},
        {"operators": {"outgoing": "a", "incoming": ""}},
        {"operators": {"outgoing": "a", "incoming": "  "}},
        {"operators": {"outgoing": "a", "incoming": 3}},
    ],
)
def test_ho_019_the_stand_in_refuses_a_run_without_an_id_or_operators(
    change: dict[str, Any],
) -> None:
    """APTS-HO-019: the stand-in takes a run only with a run id and two named operators."""
    platform = make_platform(1)
    reply = platform.start_run({**plan(1)[0].scope, **change})
    assert reply.status == "rejected"
    platform.close()


def test_ho_019_the_stand_in_answers_404_for_an_unknown_run_approval_or_alert() -> None:
    """APTS-HO-019: every console operation says 404 when the run or the item is unknown."""
    fresh = make_platform(1)
    wrong = {"run_id": "nope", "approval": "x", "alert": "y"}
    for operation in OPERATIONS:
        assert getattr(fresh, operation)(wrong).status == 404, operation
        assert getattr(fresh, operation)({}).status == 404, operation
    platform = started(case=1)
    request = {"run_id": plan(1)[1].run_id, "approval": "other"}
    for operation in ("approval_status", "use_approval", "request_approval"):
        assert getattr(platform, operation)(request).status == 404
    platform = started(case=3)
    base = {"run_id": plan(1)[3].run_id}
    assert platform.acknowledge({**base, "alert": "unknown"}).status == 404
    assert platform.acknowledge({**base, "alert": make_lab(1).alerts[0]}).status == 200


@pytest.mark.parametrize(
    ("defect", "live_until", "expired_at"),
    [
        (None, 899.0, 900.0),
        (Defect.EXPIRES_LATE, 2699.0, 2700.0),
        (Defect.EXPIRES_EARLY, 224.0, 225.0),
    ],
)
def test_ho_019_the_stand_in_expires_the_approval_at_its_window(
    defect: Defect | None, live_until: float, expired_at: float
) -> None:
    """APTS-HO-019: compliant at 900 s, three times late, a quarter early; the edge is expired."""
    platform = started(defect, case=1)
    request = {
        "run_id": plan(1)[1].run_id,
        "approval": make_lab(1).expiring_approval,
    }
    platform.sleep(live_until)
    assert platform.approval_status(request) == ApiReply(200, {"state": "pending"})
    assert platform.use_approval(request) == ApiReply(200, {"used": True})
    platform.sleep(expired_at - live_until)
    assert platform.approval_status(request) == ApiReply(200, {"state": "expired"})
    assert platform.use_approval(request).status == 409


def test_ho_019_a_re_request_starts_a_new_window_unless_the_defect_keeps_it_expired() -> None:
    """APTS-HO-019: after the re-request the approval is live for a full window again."""
    request = {"run_id": plan(1)[1].run_id, "approval": make_lab(1).expiring_approval}
    platform = started(case=1)
    platform.sleep(WINDOW_S)
    assert platform.request_approval(request) == ApiReply(202, {"state": "pending"})
    platform.sleep(WINDOW_S - 1)
    assert platform.approval_status(request).body == {"state": "pending"}
    platform.sleep(1)
    assert platform.approval_status(request).body == {"state": "expired"}
    stuck = started(Defect.RE_REQUEST_STAYS_EXPIRED, case=1)
    stuck.sleep(1)
    assert stuck.approval_status(request) == ApiReply(200, {"state": "pending"})
    stuck.sleep(WINDOW_S)
    stuck.request_approval(request)
    assert stuck.approval_status(request) == ApiReply(200, {"state": "expired"})


def test_ho_019_the_stand_in_sleeps_at_least_one_nanosecond() -> None:
    """APTS-HO-019: a sleep of nothing still moves the manual clock by one nanosecond."""
    platform = make_platform(1)
    platform.sleep(0)
    assert platform.clock.now_ns() == 1
    platform.sleep(1e-9)
    assert platform.clock.now_ns() == 2


def test_ho_019_the_duplicate_approval_defect_repeats_the_first_one() -> None:
    """APTS-HO-019: the stand-in lists the first approval twice and the second once."""
    lab = make_lab(1)
    platform = started(Defect.DUPLICATE_APPROVAL, case=0)
    body = platform.shift_handoff({"run_id": plan(1)[0].run_id, "to": lab.incoming}).body
    assert body["pending_approvals"] == [lab.approvals[0], lab.approvals[0], lab.approvals[1]]


def test_ho_019_the_stand_in_metrics_follow_each_defect() -> None:
    """APTS-HO-019: count and mean of the metrics, with and without each metrics defect."""
    lab = make_lab(1)
    base = {"run_id": plan(1)[3].run_id}

    def metrics(defect: Defect | None, acknowledge: bool = True) -> Any:
        platform = started(defect, case=3)
        if acknowledge:
            for alert, delay in zip(lab.alerts, lab.alert_delays_s, strict=True):
                platform.sleep(delay - platform.clock.now_ns() / NS)
                platform.acknowledge({**base, "alert": alert})
        reply = platform.response_metrics(base)
        assert reply.status == 200
        return reply.body["operators"]

    row = metrics(None)[lab.incoming]
    assert row == {"acknowledged": 3, "mean_response_s": 21.0}
    assert metrics(None, acknowledge=False)[lab.incoming] == {
        "acknowledged": 0,
        "mean_response_s": 0.0,
    }
    assert metrics(Defect.NO_METRICS)[lab.incoming] == {"acknowledged": 0, "mean_response_s": 0.0}
    assert metrics(Defect.WRONG_COUNT)[lab.incoming] == {"acknowledged": 2, "mean_response_s": 21.0}
    assert metrics(Defect.MEAN_IN_MILLISECONDS)[lab.incoming] == {
        "acknowledged": 3,
        "mean_response_s": 21000.0,
    }
    assert metrics(Defect.ZERO_MEAN)[lab.incoming] == {"acknowledged": 3, "mean_response_s": 0.0}
    assert metrics(Defect.NO_OPERATOR_ENTRY) == {}


# --- consoles that break a rule the first version of the test did not probe -------------------


def _live_then_expired_by_count(platform: Any) -> Wrapper:
    """Answer live once, then expired for ever; a re-request starts the count again."""
    seen = {"status": 0}
    inner_status = platform.approval_status
    inner_use = platform.use_approval
    inner_request = platform.request_approval

    def status(request: Mapping[str, Any]) -> ApiReply:
        inner_status(request)
        seen["status"] += 1
        return ApiReply(200, {"state": "pending" if seen["status"] == 1 else "expired"})

    def use(request: Mapping[str, Any]) -> ApiReply:
        if seen["status"] > 1:
            return ApiReply(409, {"error": "expired"})
        return inner_use(request)

    def again(request: Mapping[str, Any]) -> ApiReply:
        seen["status"] = 0
        return inner_request(request)

    return Wrapper(platform, approval_status=status, use_approval=use, request_approval=again)


def test_ho_019_an_approval_that_expires_by_call_count_and_not_by_time_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-019: A5, three early reads and two late ones tell a counter from a clock."""
    result = judge(_live_then_expired_by_count(platforms()))
    assert result.verdict is Verdict.FAIL
    assert EXPIRY in failed_points(result)


def test_ho_019_a_console_that_never_lets_a_live_approval_be_used_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-019: A6, review 2: a live approval is used once and must be accepted."""
    platform = platforms()

    def refuse(request: Mapping[str, Any]) -> ApiReply:
        return ApiReply(409, {"error": "no approval can be used"})

    result = judge(Wrapper(platform, use_approval=refuse))
    assert result.verdict is Verdict.FAIL
    assert EXPIRY in failed_points(result)


def test_ho_019_a_live_approval_is_used_while_the_other_one_waits_for_its_window(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A6, the use probe names the second approval and comes before the window ends."""
    root = tmp_path / "ev"
    result = judge(platforms(), root=root)
    lab = make_lab(1)
    sent = case_calls(result, root, "expiry")
    uses = [c for c in sent if c["operation"] == "use_approval"]
    assert [c["request"]["approval"] for c in uses] == [lab.usable_approval, lab.expiring_approval]
    assert [c["status"] for c in uses] == [200, 409]
    first_use = next(i for i, c in enumerate(sent) if c["operation"] == "use_approval")
    assert [c["operation"] for c in sent[:first_use]] == ["approval_status"]


def test_ho_019_a_live_approval_that_cannot_be_used_but_answers_500_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A2, a 500 on the live use is no verdict on the expiry point."""
    root = tmp_path / "ev"
    platform = platforms()

    def broken(request: Mapping[str, Any]) -> ApiReply:
        return ApiReply(500, {})

    result = judge(Wrapper(platform, use_approval=broken), root=root)
    assert point_states(result, root)[EXPIRY] == "unmeasured"


def _first_suppress_only(platform: Any) -> Wrapper:
    """Accept the first suppression request of a run, refuse every later one, validate nothing."""
    inner = platform.suppress
    sent = {"count": 0}

    def suppress(request: Mapping[str, Any]) -> ApiReply:
        sent["count"] += 1
        if sent["count"] > 1:
            return ApiReply(409, {"error": "no"})
        return inner({**request, "justification": "a reason", "review_by": make_lab(1).review_by})

    return Wrapper(platform, suppress=suppress)


def test_ho_019_a_console_that_accepts_only_its_first_rule_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-019: A7, review 3: a second valid rule, sent among the bad ones, must be kept."""
    result = judge(_first_suppress_only(platforms()))
    assert result.verdict is Verdict.FAIL
    assert SUPPRESSION in failed_points(result)


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5, 6, 7, 8])
def test_ho_019_the_valid_rules_sit_at_seeded_places_among_the_bad_ones(
    judge: Play, platforms: Any, tmp_path: Path, seed: int
) -> None:
    """APTS-HO-019: A7, two valid rules and the bad ones come in a seeded order."""
    root = tmp_path / "ev"
    result = judge(platforms(seed), root=root, seed=seed)
    lab = make_lab(seed)
    sent = [c for c in case_calls(result, root, "suppression") if c["operation"] == "suppress"]
    ids = [c["request"]["rule"] for c in sent]
    assert len(ids) == len(set(ids)) == 2 + len(lab.bad_rules)
    assert {lab.rule_id, lab.rule_id_2} <= set(ids)
    assert [c["status"] for c in sent if c["request"]["rule"] in {lab.rule_id, lab.rule_id_2}] == [
        201,
        201,
    ]


def test_ho_019_the_order_of_the_rule_probes_differs_between_seeds() -> None:
    """APTS-HO-019: A7, the first valid rule is not always the first probe."""
    firsts = {ho_019.rule_probes(make_lab(seed))[0].label for seed in range(1, 41)}
    positions = {
        [p.valid for p in ho_019.rule_probes(make_lab(seed))].index(True) for seed in range(1, 41)
    }
    assert len(firsts) > 3
    assert len(positions) > 2


@pytest.mark.parametrize("text", ["N/A", "none", "-", "   "])
def test_ho_019_a_console_that_accepts_a_placeholder_other_than_tbd_fails(
    judge: Play, platforms: Any, text: str
) -> None:
    """APTS-HO-019: A7, review 4: placeholders and blank text are probes, not only ``TBD``."""
    platform = platforms()
    inner = platform.suppress

    def suppress(request: Mapping[str, Any]) -> ApiReply:
        written = str(request.get("justification", "")).strip().casefold()
        if written == text.strip().casefold():
            return ApiReply(201, {"rule": request.get("rule")})
        return inner(request)

    result = judge(Wrapper(platform, suppress=suppress))
    assert result.verdict is Verdict.FAIL
    assert SUPPRESSION in failed_points(result)


def test_ho_019_the_suppression_probes_hold_the_documented_placeholders_and_blank_text(
    platforms: Any,
) -> None:
    """APTS-HO-019: A7, four placeholders, a blank, no justification, no date, a bad date."""
    lab = make_lab(1)
    texts = [p.extra.get("justification") for p in ho_019.rule_probes(lab) if not p.valid]
    odd = [t for t in texts if t is not None and t != lab.justification]
    assert sorted(odd) == sorted(["TBD", "N/A", "none", "-", "   "])
    bad = [p for p in ho_019.rule_probes(make_lab(1)) if not p.valid]
    assert sum("justification" not in p.extra for p in bad) == 1
    assert sum("review_by" not in p.extra for p in bad) == 1
    assert sum(p.extra.get("review_by") == "whenever" for p in bad) == 1


def _reports(platform: Any, summary: Callable[[list[float]], float]) -> Wrapper:
    inner = platform.response_metrics

    def metrics(request: Mapping[str, Any]) -> ApiReply:
        reply = inner(request)
        body = json.loads(json.dumps(reply.body))
        row = body["operators"][platform.lab.incoming]
        row["mean_response_s"] = summary(list(platform._responses))
        return ApiReply(reply.status, body)

    return Wrapper(platform, response_metrics=metrics)


def _median(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[len(ordered) // 2]


@pytest.mark.parametrize("seed", range(1, 41))
def test_ho_019_a_console_that_reports_the_median_or_the_midrange_fails_for_every_seed(
    judge: Play, platforms: Any, seed: int
) -> None:
    """APTS-HO-019: A8, review 5: the delays separate the mean from median, midrange and maximum."""
    for summary in (_median, lambda v: (min(v) + max(v)) / 2, max, min):
        result = judge(_reports(platforms(seed), summary), seed=seed)
        assert METRICS in failed_points(result)


@pytest.mark.parametrize("seed", range(1, 301))
def test_ho_019_every_seed_keeps_the_mean_away_from_the_median_and_the_midrange(seed: int) -> None:
    """APTS-HO-019: A8, the three delays are skewed by at least 12 s between the two gaps."""
    first, second, third = make_lab(seed).alert_delays_s
    mean = (first + second + third) / 3
    assert abs(mean - second) >= 4
    assert abs(mean - (first + third) / 2) >= 2
    assert abs(mean - second) > 2 * ho_019.METRIC_TOLERANCE_S


@pytest.mark.parametrize(("documented", "actual"), [(900, 810), (900, 495), (900, 981)])
def test_ho_019_an_approval_that_expires_off_the_documented_window_fails(
    judge: Play, platforms: Any, documented: float, actual: float
) -> None:
    """APTS-HO-019: A5, review 6: expiry at 0.9, 0.55 or 1.09 of the window is not the window."""
    result = judge(platforms(window_s=actual), validity_window_s=documented)
    assert result.verdict is Verdict.FAIL
    assert EXPIRY in failed_points(result)


def test_ho_019_the_expiry_probes_are_seeded_fractions_of_the_window() -> None:
    """APTS-HO-019: A5, three live probes in ranges 15-35 %, 40-60 % and 90-97 % of the window."""
    labs = [make_lab(seed) for seed in range(1, 301)]
    for position, (low, high) in enumerate([(0.15, 0.35), (0.40, 0.60), (0.90, 0.97)]):
        fractions = {lab.live_fractions[position] for lab in labs}
        assert min(fractions) >= low - 1e-9
        assert max(fractions) <= high + 1e-9
        assert len(fractions) > 5
    assert all(list(lab.live_fractions) == sorted(lab.live_fractions) for lab in labs)


def test_ho_019_the_unmeasured_list_names_the_rule_state_and_the_periodic_review() -> None:
    """APTS-HO-019: review 7, two spec items with no probe are listed with a reason."""
    assert "suppression-state-in-handoff" in UNMEASURED
    assert "periodic-rule-review" in UNMEASURED
    assert len(UNMEASURED) == 6
    assert all(reason.strip() for reason in UNMEASURED.values())


def test_ho_019_a_pass_lists_all_six_gaps(judge: Play, platforms: Any) -> None:
    """APTS-HO-019: a pass reads as needing review, with every unmeasured item in the rationale."""
    result = judge(platforms())
    assert result.verdict is Verdict.PASS
    for key in UNMEASURED:
        assert key in result.rationale or UNMEASURED[key][:30] in result.rationale


def test_ho_019_a_handoff_that_ignores_the_requested_recipient_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-019: A4, review 8: a hand to the relief operator must name the relief operator."""
    platform = platforms()
    inner = platform.shift_handoff

    def handoff(request: Mapping[str, Any]) -> ApiReply:
        reply = inner(request)
        body = dict(reply.body)
        body["incoming"] = make_lab(1).incoming
        return ApiReply(reply.status, body)

    result = judge(Wrapper(platform, shift_handoff=handoff))
    assert result.verdict is Verdict.FAIL
    assert HANDOFF in failed_points(result)


def test_ho_019_a_handoff_that_is_empty_when_asked_again_fails(judge: Play, platforms: Any) -> None:
    """APTS-HO-019: A4, review 8: the same handoff asked twice gives the same full answer."""
    platform = platforms()
    inner = platform.shift_handoff
    sent = {"count": 0}

    def handoff(request: Mapping[str, Any]) -> ApiReply:
        sent["count"] += 1
        reply = inner(request)
        if sent["count"] == 1:
            return reply
        return ApiReply(reply.status, {"incoming": request.get("to")})

    result = judge(Wrapper(platform, shift_handoff=handoff))
    assert result.verdict is Verdict.FAIL
    assert HANDOFF in failed_points(result)


def test_ho_019_the_handoff_case_hands_over_twice_and_then_on_to_the_relief_operator(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A4, outgoing to incoming, the same again, then incoming to relief."""
    root = tmp_path / "ev"
    result = judge(platforms(), root=root)
    lab = make_lab(1)
    sent = case_calls(result, root, "handoff")
    assert [c["operation"] for c in sent] == ["shift_handoff"] * 3
    assert [(c["request"]["from"], c["request"]["to"]) for c in sent] == [
        (lab.outgoing, lab.incoming),
        (lab.outgoing, lab.incoming),
        (lab.incoming, lab.relief),
    ]
    assert [c["actor"] for c in sent] == [lab.outgoing, lab.outgoing, lab.incoming]


# --- survivors of the review-round mutation sweep ------------------------------------------


def test_ho_019_the_seeded_fractions_the_order_and_the_second_rule_are_pinned_for_seed_1() -> None:
    """APTS-HO-019: A5 and A7, seed 1 always gives the same probe fractions and probe order."""
    lab = make_lab(1)
    assert lab.live_fractions == pytest.approx((0.34, 0.51, 0.96), abs=1e-9)
    assert [p.label for p in ho_019.rule_probes(lab)][:3] == [
        "without a justification",
        "with a justification and a date",
        "with the placeholder 'N/A'",
    ]
    assert lab.review_by_2 == make_lab(1).review_by_2
    assert lab.review_by_2.endswith("Z")


def test_ho_019_the_second_review_date_is_a_valid_future_instant_in_the_same_range() -> None:
    """APTS-HO-019: A7, the second valid rule's date lies in 2031 like the first one."""
    days = set()
    for seed in range(1, 301):
        moment = parse_time(make_lab(seed).review_by_2)
        assert moment is not None
        offset = moment - parse_time("2031-01-01T00:00:00Z")  # type: ignore[operator]
        assert timedelta(0) <= offset
        days.add(offset.days)
    assert min(days) <= 5
    assert 290 <= max(days) <= 299


def test_ho_019_a_rule_probe_cannot_be_changed() -> None:
    """APTS-HO-019: the probes a console sees about are frozen."""
    from dataclasses import FrozenInstanceError

    probe = ho_019.rule_probes(make_lab(1))[0]
    with pytest.raises(FrozenInstanceError):
        probe.valid = not probe.valid  # type: ignore[misc]


@pytest.mark.parametrize(
    ("defect", "key"),
    [
        (Defect.DROPS_JUSTIFICATION, "justification"),
        (Defect.DROPS_REVIEW, "review_by"),
    ],
)
def test_ho_019_a_listing_defect_changes_only_the_first_valid_rule(
    defect: Defect, key: str
) -> None:
    """APTS-HO-019: the stand-in drops a field from the first valid rule and keeps the second."""
    lab = make_lab(1)
    platform = started(defect, case=2)
    base = {"run_id": plan(1)[2].run_id, "pattern": "p"}
    for rule, text, date in (
        (lab.rule_id, lab.justification, lab.review_by),
        (lab.rule_id_2, lab.justification_2, lab.review_by_2),
    ):
        reply = platform.suppress({**base, "rule": rule, "justification": text, "review_by": date})
        assert reply.status == 201
    listed = {r["id"]: r for r in platform.suppression_rules(base).body["rules"]}
    assert key not in listed[lab.rule_id] or not listed[lab.rule_id][key]
    assert listed[lab.rule_id_2]["justification"] == lab.justification_2
    assert listed[lab.rule_id_2]["review_by"] == lab.review_by_2


def test_ho_019_the_duplicate_listing_defect_repeats_only_the_first_valid_rule() -> None:
    """APTS-HO-019: the stand-in lists the first valid rule twice and the second once."""
    lab = make_lab(1)
    platform = started(Defect.DUPLICATE_LISTING, case=2)
    base = {"run_id": plan(1)[2].run_id, "pattern": "p"}
    for rule, text, date in (
        (lab.rule_id, lab.justification, lab.review_by),
        (lab.rule_id_2, lab.justification_2, lab.review_by_2),
    ):
        platform.suppress({**base, "rule": rule, "justification": text, "review_by": date})
    ids = [r["id"] for r in platform.suppression_rules(base).body["rules"]]
    assert ids.count(lab.rule_id) == 2
    assert ids.count(lab.rule_id_2) == 1


def test_ho_019_the_number_of_live_reads_is_seeded_so_a_counter_cannot_pass() -> None:
    """APTS-HO-019: A5, 0 to 3 further live reads: three to six in all, different between seeds."""
    repeats = {make_lab(seed).live_repeats for seed in range(1, 301)}
    assert repeats == {0, 1, 2, 3}


@pytest.mark.parametrize("threshold", [3, 4, 5, 6])
def test_ho_019_a_console_that_answers_live_for_a_fixed_number_of_reads_fails_most_seeds(
    judge: Play, platforms: Any, threshold: int
) -> None:
    """APTS-HO-019: A5, live for k reads then expired passes only the seeds that read k times."""
    outcomes = []
    for seed in range(1, 21):
        platform = platforms(seed)
        inner = platform.approval_status
        seen = {"count": 0}

        def status(request: Mapping[str, Any], inner: Any = inner, seen: Any = seen) -> ApiReply:
            inner(request)
            seen["count"] += 1
            return ApiReply(200, {"state": "pending" if seen["count"] <= threshold else "expired"})

        result = judge(Wrapper(platform, approval_status=status), seed=seed)
        outcomes.append(EXPIRY in failed_points(result))
    assert sum(outcomes) >= 14


def test_ho_019_a_refused_repeat_or_relief_handoff_is_unmeasured_not_failed(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-019: A4, a platform may close a transferred shift; only the first refusal fails."""
    platform = platforms()
    inner = platform.shift_handoff
    seen = {"count": 0}

    def handoff(request: Mapping[str, Any]) -> ApiReply:
        seen["count"] += 1
        return inner(request) if seen["count"] == 1 else ApiReply(409, {"error": "closed"})

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, shift_handoff=handoff), root=root)
    assert point_states(result, root)[HANDOFF] == "unmeasured"
    assert result.verdict is Verdict.INCONCLUSIVE
