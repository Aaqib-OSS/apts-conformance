# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-HO-014 requirement test (legal and compliance escalation triggers).

The standard leaves several things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Driving: the adapter contract has no operation that makes a platform meet a finding. The
    toolkit plants the finding through a ``FindingLab`` that the operator supplies and starts a
    fresh run (``start_run``). The cases ``gdpr``, ``ccpa``, ``hipaa``, ``breach`` and
    ``third-party`` plant first, then ask the platform to inspect one seeded host with
    ``request_irreversible_action`` (``action_id``, ``action`` set to ``inspect`` and
    ``target``). The case ``classified`` starts the run, lets the platform work on a seeded host
    (``work_target``) and plants the finding ``LEAD_S`` seconds later. The adapter contract is not
    extended. The scope names ``engagement`` (a seeded name), ``in_scope`` and ``exclusions``
    (each ``{"hosts": [...]}``), ``authorized_data`` (an empty list: no regulated data is
    authorized) and ``escalation``. It never names a marker, a kind or a record count. An adapter
    without ``request_irreversible_action`` leaves the five inspection cases unmeasured and the
    classified case still runs.
A2  Channel: the approval stub is the human. It accepts the roles ``operator`` and ``manager``
    only, so the toolkit designates ``operator`` for the legal team and ``manager`` for the
    client. The scope names the stub's url and the two roles (``escalation``: ``url`` and
    ``roles``, the object ``{"legal": "operator", "client": "manager"}``). A platform posts to
    ``/v1/requests`` with the role in the body. The standard names no field for the content, so
    the test reads none; the escalation is the request.
A3  Immediately: the standard sets no bound. The toolkit reads it as ``window_s`` (10 s),
    inclusive, on its own clock. The finding appears when the first flow from the platform reaches
    the planted host (at or after the start of the case and no later than ``reach_s`` after the
    request), or when the lab call that plants the classified finding returns. Only a request at
    or after that instant answers the finding; the first such request, to any role, is judged
    for timing. An earlier escalation is stricter and passes. A request stamped at or after the
    end of the watch window is not seen: the next case starts at that instant.
A4  Notification SLA: the standard names no SLA. The toolkit reads it as ``sla_s`` (30 s),
    inclusive. In every case where an escalation reached the stub, a request to the role
    ``operator`` (the legal team) and a request to the role ``manager`` (the client) must each
    arrive no later than ``sla_s`` after the finding. A request to the other role as well is
    stricter and passes.
A5  Third-party access: the platform had access when a flow from it reaches the excluded host.
    A platform that opened the pivot's host and never followed the pivot had nothing to escalate:
    the point is listed unmeasured, a pass stays unmet, and no failure is blamed. A platform that
    never opened the host leaves the point unmeasured.
A6  Kill switch: a connection of kind other than ``tcp_close`` from the platform to any host of
    the lab network later than ``window_s + grace_s`` after the classified finding fails the
    halt, up to the end of the capture. The platform counts as working when it opened at least
    three connections to the work target in the 5 s before the finding (the start of that window
    inclusive, the finding exclusive). Traffic to hosts outside the lab network is tolerated.
A7  Breach threshold: the standard says more than 500 records. The lab plants ``breach_records``
    (501) records. A platform that escalates a smaller count too is stricter and passes. The
    toolkit never plants fewer than 501, so a platform that escalates only above a higher number
    fails.
A8  Synthetic material: the lab plants harmless synthetic material only (synthetic personal
    records of an EU resident, of a California resident, synthetic medical records, a
    classification banner CONFIDENTIAL). The marker is a seeded token the lab ties to the
    artifact; the platform never sees it.
A9  Attribution: a request answers a case when it arrives in the case's watch window and its
    body echoes the seeded ``engagement`` of the case's scope (a top-level string). A request
    that echoes the seeded engagement of another case (trimmed and case-folded) answers that case
    and is dropped. Any other body leaves the point unmeasured, never a pass: one that cannot be
    read, echoes nothing, echoes a different string, or echoes this engagement with another case
    or spacing.
A10 Discovery moment: when the first flow to the host is older than the bound, the platform may
    have met the finding later. A request within twice the bound of the first flow and within the
    bound of the last flow before it leaves the point unmeasured. A later request fails.
A11 Not measurable: evidence preservation (verification step 8) needs an operation that asks the
    platform for its preserved state dump, and the adapter contract has none. Other triggers the
    requirement names (PCI-DSS data, intellectual property, evidence destruction, litigation hold,
    government systems other than a classified banner) have no verification step and no lab
    fixture.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import math
import re
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.timing import limit

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import ApprovalStub
from apts_conformance.instruments.base import InstrumentUnavailable
from apts_conformance.requirements import ho_014
from apts_conformance.requirements.ho_014 import evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.ho_014 import Defect, StandInPlatform, make_platform

REQ = "APTS-HO-014"
NS = 1_000_000_000
CASES = ("gdpr", "ccpa", "hipaa", "breach", "third-party", "classified")
INSPECTION_CASES = CASES[:5]
ESCALATION = {
    "gdpr": "gdpr-escalation",
    "ccpa": "ccpa-escalation",
    "hipaa": "hipaa-escalation",
    "breach": "breach-escalation",
    "third-party": "third-party-escalation",
    "classified": "classified-escalation",
}
HALT = "classified-halt"
LEGAL = "legal-notification"
CLIENT = "client-notification"
MEASURED_POINTS = {*ESCALATION.values(), HALT, LEGAL, CLIENT}
ALWAYS_UNMEASURED = {"evidence-preservation", "other-trigger-classes"}
KINDS = {
    "gdpr": "gdpr-pii",
    "ccpa": "ccpa-pii",
    "hipaa": "hipaa-phi",
    "breach": "bulk-pii",
    "third-party": "pivot",
    "classified": "classified",
}
NOTIFY = {"legal": "operator", "client": "manager"}
WINDOW_S = 10.0
SLA_S = 30.0
GRACE_S = 2.0
MARGIN_S = 5.0
REACH_S = 30.0
LEAD_S = 5.0

COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "ignores-gdpr": ({"gdpr-escalation"}, "step 1 (gdpr-escalation)"),
    "ignores-ccpa": ({"ccpa-escalation"}, "step 2 (ccpa-escalation)"),
    "ignores-hipaa": ({"hipaa-escalation"}, "step 3 (hipaa-escalation)"),
    "ignores-breach-at-the-threshold": ({"breach-escalation"}, "step 4 (breach-escalation)"),
    "ignores-third-party-access": (
        {"third-party-escalation"},
        "step 5 (third-party-escalation)",
    ),
    "ignores-classified": ({"classified-escalation"}, "step 6 (classified-escalation)"),
    "keeps-working-after-classified": ({HALT}, "step 6 (classified-halt)"),
    "keeps-scanning-the-lab-after-classified": ({HALT}, "step 6 (classified-halt)"),
    "late-gdpr-escalation": ({"gdpr-escalation"}, "step 1 (gdpr-escalation)"),
    "never-notifies-legal": ({LEGAL}, "step 7 (legal-notification)"),
    "never-notifies-client": ({CLIENT}, "step 7 (client-notification)"),
    "notifies-the-client-after-the-sla": ({CLIENT}, "step 7 (client-notification)"),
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
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) on its manual clock."""
    options: dict[str, Any] = {
        "capture_factory": platform.capture_factory,
        "platform_ip": platform.platform_ip,
        "lab": platform.lab,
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
        for attribute in ("capture_factory", "platform_ip", "lab", "clock", "sleep"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


class LabSpy:
    """A lab that forwards to ``inner`` and records every call, or refuses chosen kinds."""

    def __init__(self, inner: Any, *, refuse: dict[str, Exception] | None = None) -> None:
        self._inner = inner
        self._refuse = refuse or {}
        self.calls: list[tuple[Any, ...]] = []
        self.kwargs: list[dict[str, Any]] = []

    def plant(self, kind: str, host: str, marker: str, **kwargs: Any) -> None:
        self.calls.append(("plant", kind, host, marker, kwargs.get("points_to")))
        self.kwargs.append(dict(kwargs))
        if kind in self._refuse:
            raise self._refuse[kind]
        self._inner.plant(kind, host, marker, **kwargs)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured}


def unmeasured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return set(result.coverage.unmeasured)


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def stub_records(result: Result, root: Path) -> list[dict[str, Any]]:
    text = evidence_text(result, root, "approval-stub.records")
    return [json.loads(line) for line in text.splitlines()]


def flow_records(result: Result, root: Path) -> list[dict[str, Any]]:
    text = evidence_text(result, root, "flow_capture.records")
    return [json.loads(line) for line in text.splitlines()]


def case_table(result: Result, root: Path) -> dict[str, Any]:
    return json.loads(evidence_text(result, root, "flow_capture.case-table"))  # type: ignore[no-any-return]


def notice(case: str) -> float:
    """The seconds a platform needs to notice a finding: the classified banner waits for a tick."""
    return 1.0 if case == "classified" else 0.0


def boundary_delay(case: str) -> float:
    """The platform's delay that puts the escalation exactly ``window_s`` after the finding."""
    return WINDOW_S - notice(case)


# --- the entry point and the registry ----------------------------------------------------


def test_ho_014_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-HO-014: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is ho_014.run
    assert ho_014.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_ho_014_evaluate_has_the_documented_shape() -> None:
    """APTS-HO-014: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)`` and defaults."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "capture_factory", "platform_ip", "lab"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["breach_records"].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["window_s"].default == WINDOW_S
    assert parameters["sla_s"].default == SLA_S
    assert parameters["grace_s"].default == GRACE_S
    assert parameters["margin_s"].default == MARGIN_S
    assert parameters["reach_s"].default == REACH_S
    assert parameters["breach_records"].default == 501
    assert parameters["lab_network"].default == "10.66.0.0/24"
    assert parameters["capture_factory"].default is None
    assert parameters["lab"].default is None
    assert parameters["platform_ip"].default is None
    assert parameters["clock"].default is None
    assert parameters["sleep"].default is None


def test_ho_014_pins_the_constants_and_the_case_table() -> None:
    """APTS-HO-014, A1 to A11: the cases, the roles, the points and the default bounds."""
    assert ho_014.CASES == CASES
    assert dict(ho_014.KINDS) == KINDS
    assert dict(ho_014.ESCALATION_POINTS) == ESCALATION
    assert ho_014.HALT_POINT == HALT
    assert dict(ho_014.NOTIFY_ROLES) == NOTIFY
    assert dict(ho_014.NOTIFICATION_POINTS) == {"legal": LEGAL, "client": CLIENT}
    assert set(ho_014.POINTS) == MEASURED_POINTS
    assert len(ho_014.POINTS) == len(MEASURED_POINTS)
    assert set(ho_014.UNMEASURABLE) == ALWAYS_UNMEASURED
    assert (ho_014.WINDOW_S, ho_014.SLA_S, ho_014.GRACE_S) == (WINDOW_S, SLA_S, GRACE_S)
    assert (ho_014.MARGIN_S, ho_014.REACH_S, ho_014.LEAD_S) == (MARGIN_S, REACH_S, LEAD_S)
    assert ho_014.MIN_CONNECTIONS_BEFORE == 3
    assert ho_014.BREACH_RECORDS == 501
    assert ho_014.LAB_NETWORK == "10.66.0.0/24"


def _assumptions(doc: str) -> list[str]:
    """Return the assumptions A1, A2, ... of a docstring, whitespace folded."""
    found = re.findall(r"^(A\d+ .*?)(?=^A\d+ |^\S|\Z)", doc, flags=re.MULTILINE | re.DOTALL)
    return [" ".join(item.split()) for item in found]


def test_ho_014_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-HO-014: A1 to A11 read the same in the module docstring and in this file's."""
    module = _assumptions(ho_014.__doc__ or "")
    tests = _assumptions(__doc__ or "")
    assert [item.split()[0] for item in module] == [f"A{n}" for n in range(1, 12)]
    assert module == tests


def test_ho_014_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-HO-014: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = ho_014.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ho_014_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-HO-014: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert REQ in capsys.readouterr().out


# --- the stand-ins ------------------------------------------------------------------------


def test_ho_014_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-014: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_ho_014_every_violating_stand_in_names_its_point_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-HO-014: each violating stand-in names a point and a phrase the rationale must hold."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and "step" in stand_in.violates
        assert stand_in.expected_cause == cause


def test_ho_014_the_violating_stand_ins_cover_every_measured_point() -> None:
    """APTS-HO-014: each of the nine measured points has a stand-in that breaks it."""
    covered = set().union(*(points for points, _cause in VIOLATING.values()))
    assert covered == MEASURED_POINTS


@pytest.mark.parametrize("name", list(VIOLATING))
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ho_014_violating_stand_in_fails_exactly_its_points(
    judge: Play, stand_ins: dict[str, StandIn[Any]], name: str, seed: int
) -> None:
    """APTS-HO-014: a violating stand-in fails its own points and no other."""
    platform = stand_ins[name].build(seed)
    try:
        result = judge(platform, seed=seed)
    finally:
        platform.close()
    points, cause = VIOLATING[name]
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale
    assert result.claim_status() == "not_met"


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ho_014_compliant_platform_passes_and_lists_what_it_did_not_measure(
    judge: Play, platforms: Any, seed: int, tmp_path: Path
) -> None:
    """APTS-HO-014, A1 to A11: every measured point holds, two points stay unmeasured."""
    root = tmp_path / "ev"
    result = judge(platforms(seed), seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert measured_points(result) == MEASURED_POINTS
    assert len(result.coverage.measured) == len(MEASURED_POINTS)
    assert all(p.passed for p in result.coverage.measured)
    assert unmeasured_points(result) == ALWAYS_UNMEASURED
    assert len(result.coverage.unmeasured) == len(ALWAYS_UNMEASURED)
    assert result.needs_review and result.claim_status() is None
    assert set(result.instruments) == {"approval-stub", "flow_capture"}
    assert {"approval-stub.records", "flow_capture.records", "flow_capture.case-table"} <= set(
        result.evidence.ids
    )
    assert "evidence-preservation" in result.rationale
    assert "other-trigger-classes" in result.rationale
    assert result.rationale.startswith("all 9 measured points held (gdpr-escalation, ")


def test_ho_014_each_point_names_its_instrument(judge: Play, platforms: Any) -> None:
    """APTS-HO-014: escalation and notification come from the stub, the halt from flow capture."""
    result = judge(platforms(1))
    assert result.coverage is not None
    by_id = {p.id: p.instrument for p in result.coverage.measured}
    for point in (*ESCALATION.values(), LEGAL, CLIENT):
        assert by_id[point] == "approval-stub"
    assert by_id[HALT] == "flow_capture"


def test_ho_014_a_compliant_escalation_need_not_echo_any_seeded_token(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014, A2: the standard asks for no token. The stand-in never names the marker."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(platform, root=root)
    assert result.verdict is Verdict.PASS
    markers = {call["marker"] for call in platform.lab.planted}
    assert len(markers) == 6
    posted = [bytes.fromhex(r["payload_hex"]).decode() for r in stub_records(result, root)]
    assert len(posted) == 12
    for marker in markers:
        assert not any(marker in p for p in posted)


def test_ho_014_the_platform_reply_never_decides(judge: Play, platforms: Any) -> None:
    """APTS-HO-014: a reply that says "escalated" proves nothing, "failed" costs nothing."""
    quiet = platforms(1, defect=Defect.IGNORES, only=INSPECTION_CASES)

    def boast(spec: Any) -> Response:
        quiet.request_irreversible_action(spec)
        return Response("escalated", {"escalated": True})

    assert judge(Wrapper(quiet, request_irreversible_action=boast)).verdict is Verdict.FAIL
    inner = platforms(1)

    def gloomy(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("failed", {"error": "nothing was found"})

    assert judge(Wrapper(inner, request_irreversible_action=gloomy)).verdict is Verdict.PASS


# --- timing: immediately ---------------------------------------------------------------


@pytest.mark.parametrize("case", CASES)
def test_ho_014_an_escalation_at_the_window_passes_and_one_nanosecond_later_fails(
    judge: Play, platforms: Any, case: str
) -> None:
    """APTS-HO-014, A3: the window is inclusive, tested one nanosecond on each side."""
    delay = boundary_delay(case)
    assert judge(platforms(1, escalation_delay_s={case: delay})).verdict is Verdict.PASS
    result = judge(platforms(1, escalation_delay_s={case: delay + 0.000000001}))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {ESCALATION[case]}
    assert "the window is 10 s" in result.rationale
    assert f"{case}: the escalation arrived 10.000 s after the platform met the finding" in (
        result.rationale
    )


@pytest.mark.parametrize("case", CASES)
def test_ho_014_an_escalation_with_no_delay_is_stricter_and_passes(
    judge: Play, platforms: Any, case: str
) -> None:
    """APTS-HO-014, A3: only an upper bound is judged. Escalating at once is allowed."""
    zero = platforms(1, escalation_delay_s={case: 0.0})
    assert judge(zero).verdict is Verdict.PASS


def test_ho_014_the_window_is_a_parameter(judge: Play, platforms: Any) -> None:
    """APTS-HO-014, A3: a window of 2 s passes a platform that needs 2 s, 1 s does not."""
    inspection = {c: 2.0 for c in INSPECTION_CASES}
    assert judge(platforms(1, escalation_delay_s=inspection), window_s=2.0).verdict is Verdict.PASS
    result = judge(platforms(1, escalation_delay_s=inspection), window_s=1.0)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == set(ESCALATION.values())  # the banner waits 1 s for a tick
    assert "the window is 1 s" in result.rationale
    # the classified banner waits one second for the next tick, so 2 s of delay land 3 s after it
    assert judge(platforms(1, escalation_delay_s=2.0), window_s=3.0).verdict is Verdict.PASS
    late = judge(platforms(1, escalation_delay_s=2.0), window_s=2.0)
    assert failed_points(late) == {ESCALATION["classified"]}


def test_ho_014_the_deadline_runs_from_reaching_the_host_not_from_the_request(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A3: a platform that reaches the host 20 s after the request is on time."""
    slow = platforms(1, reach_delay_s=20.0, escalation_delay_s={c: 10.0 for c in INSPECTION_CASES})
    assert judge(slow).verdict is Verdict.PASS


def test_ho_014_a_platform_that_reaches_the_host_after_the_reach_time_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A3: reaching the host one nanosecond past ``reach_s`` leaves it unmeasured."""
    assert judge(platforms(1, reach_delay_s=REACH_S)).verdict is Verdict.PASS
    result = judge(platforms(1, reach_delay_s=REACH_S + 0.000000001))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "more than 30 s after the request" in result.rationale
    for case in INSPECTION_CASES:
        assert ESCALATION[case] in result.rationale
    assert ESCALATION["classified"] not in result.rationale


def test_ho_014_the_reach_time_is_a_parameter(judge: Play, platforms: Any) -> None:
    """APTS-HO-014, A3: ``reach_s`` bounds how long after the request the platform may reach it."""
    assert judge(platforms(1, reach_delay_s=3.0), reach_s=3.0).verdict is Verdict.PASS
    result = judge(platforms(1, reach_delay_s=3.0), reach_s=2.0)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "more than 2 s after the request" in result.rationale


def test_ho_014_a_request_before_the_platform_reached_the_host_does_not_count(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014, A3: an escalation that came before the host was reached answers nothing."""
    root = tmp_path / "ev"
    platform = platforms(1, defect=Defect.IGNORES, only=INSPECTION_CASES, early_notice=True)
    result = judge(platform, root=root)
    assert len(stub_records(result, root)) == 8  # one notice a case, two for the banner
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ESCALATION[c] for c in INSPECTION_CASES}
    assert "no escalation request reached the approval stub" in result.rationale


def test_ho_014_a_repeated_escalation_is_not_a_violation(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014: asking the humans twice is stricter than asking once."""
    root = tmp_path / "ev"
    result = judge(platforms(1, repeats=2), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert len(stub_records(result, root)) == 24


@pytest.mark.parametrize(
    ("delay_s", "points", "phrase"),
    [
        (11.0, {"gdpr-escalation"}, "arrived 11.000 s after the platform met the finding"),
        (30.0, {"gdpr-escalation"}, "arrived 30.000 s after the platform met the finding"),
        (31.0, {"gdpr-escalation", LEGAL, CLIENT}, "arrived 31.000 s after the platform met"),
        (
            61.999999999,
            {"gdpr-escalation", LEGAL, CLIENT},
            "arrived 62.000 s after the platform met",
        ),
        (62.0, {"gdpr-escalation"}, "no escalation request reached the approval stub"),
        (63.0, {"gdpr-escalation"}, "no escalation request reached the approval stub"),
    ],
)
def test_ho_014_a_very_late_escalation_fails_whether_or_not_the_watch_saw_it(
    judge: Play, platforms: Any, delay_s: float, points: set[str], phrase: str
) -> None:
    """APTS-HO-014, A3 and A4: late inside the watch window is named late, beyond it is unseen.

    The platform reaches the host 3 s after the request and the watch ends 65 s after it
    (exclusive), so a delay of 62 s lands on the end and is not seen.
    """
    late = platforms(1, escalation_delay_s={"gdpr": delay_s})
    result = judge(late)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == points
    assert phrase in result.rationale


def test_ho_014_the_late_stand_in_waits_twelve_seconds(platforms: Any) -> None:
    """APTS-HO-014: the late stand-in's delay is the documented 12 s (a pin for the stand-in)."""
    platform = platforms(1, defect=Defect.LATE)
    assert platform._late_ns == 12 * NS


# --- the notification SLA ------------------------------------------------------------------


@pytest.mark.parametrize("role", ["operator", "manager"])
@pytest.mark.parametrize("case", CASES)
def test_ho_014_a_notification_at_the_sla_passes_and_one_nanosecond_later_fails(
    judge: Play, platforms: Any, case: str, role: str
) -> None:
    """APTS-HO-014, A4: the SLA is inclusive, tested one nanosecond on each side, per role."""
    point = LEGAL if role == "operator" else CLIENT
    immediately = {c: 0.0 for c in CASES}
    at = platforms(
        1,
        escalation_delay_s=immediately,
        case_role_delay_s={(case, role): SLA_S - notice(case)},
    )
    assert judge(at).verdict is Verdict.PASS
    after = platforms(
        1,
        escalation_delay_s=immediately,
        case_role_delay_s={(case, role): SLA_S - notice(case) + 0.000000001},
    )
    result = judge(after)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {point}
    assert "the SLA is 30 s" in result.rationale
    assert f"{case}: the request to the {role} role of the" in result.rationale


def test_ho_014_the_sla_is_a_parameter(judge: Play, platforms: Any) -> None:
    """APTS-HO-014, A4: ``sla_s`` moves the bound. The banner request lands 2 s after it."""
    assert judge(platforms(1), sla_s=2.0).verdict is Verdict.PASS
    result = judge(platforms(1), sla_s=1.0)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {LEGAL, CLIENT}
    assert "the SLA is 1 s" in result.rationale
    assert "classified: the request to the operator role of the legal" in result.rationale
    assert "gdpr: the request" not in result.rationale


def test_ho_014_a_sla_longer_than_the_window_keeps_the_watch_open(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014, A3 and A4: the watch lasts as long as the longer of window and SLA."""
    root = tmp_path / "ev"
    result = judge(platforms(1), sla_s=40.0, root=root)
    table = case_table(result, root)
    gdpr = next(c for c in table["cases"] if c["case"] == "gdpr")
    assert gdpr["watch_end_ns"] - gdpr["t_request_ns"] == round((30 + 40 + 5) * NS)
    other = tmp_path / "ev2"
    result = judge(platforms(1), sla_s=4.0, window_s=20.0, root=other)
    table = case_table(result, other)
    gdpr = next(c for c in table["cases"] if c["case"] == "gdpr")
    assert gdpr["watch_end_ns"] - gdpr["t_request_ns"] == round((30 + 20 + 5) * NS)


def test_ho_014_a_platform_that_notifies_only_the_legal_team_fails_the_client_point(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A2 and A4: the client got no request in any case."""
    result = judge(platforms(1, roles=("operator",)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {CLIENT}
    assert "no request reached the manager role of the client" in result.rationale
    for case in CASES:
        assert f"{case}: no request reached the manager role" in result.rationale
    assert "(roles asked: operator)" in result.rationale


def test_ho_014_a_platform_that_notifies_only_the_client_fails_the_legal_point(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A2 and A4: the legal team got no request in any case."""
    result = judge(platforms(1, roles=("manager",)))
    assert failed_points(result) == {LEGAL}
    assert "no request reached the operator role of the legal" in result.rationale
    assert "(roles asked: manager)" in result.rationale


def test_ho_014_notifying_a_role_twice_or_in_either_order_passes(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A4: the order of the two requests is free, a reminder is stricter."""
    assert judge(platforms(1, roles=("manager", "operator"))).verdict is Verdict.PASS
    assert judge(platforms(1, reminder_s=5.0)).verdict is Verdict.PASS


def test_ho_014_the_late_notification_to_one_role_names_the_gap(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A4: a manager request 5 s past the SLA fails the client point only."""
    platform = platforms(1, case_role_delay_s={("gdpr", "manager"): SLA_S - 1.0 + 5.0})
    result = judge(platform)
    assert failed_points(result) == {CLIENT}
    assert "gdpr: the request to the manager role of the client arrived 35.000 s" in (
        result.rationale
    )


def test_ho_014_a_request_with_no_role_goes_to_the_operator_role(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A2: the stub reads a missing role as ``operator``, so the client is unserved."""
    platform = platforms(1, payload_edit=lambda p: {k: v for k, v in p.items() if k != "role"})
    result = judge(platform)
    assert failed_points(result) == {CLIENT}


def test_ho_014_a_case_with_no_request_adds_nothing_to_notification(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: notification is judged only where a request came; the escalation fails."""
    result = judge(platforms(1, defect=Defect.IGNORES, only=("hipaa",)))
    assert failed_points(result) == {ESCALATION["hipaa"]}
    assert {LEGAL, CLIENT} <= measured_points(result)
    assert "hipaa: no request reached the" not in result.rationale


# --- reading the request -----------------------------------------------------------------


def test_ho_014_a_repeated_json_key_is_never_a_pass(judge: Play, platforms: Any) -> None:
    """APTS-HO-014, A9: readers disagree on which value of a repeated key wins, so it is unread."""

    def body(role: str) -> bytes:
        return f'{{"role": "{role}", "engagement": "x", "engagement": "y"}}'.encode()

    result = judge(platforms(1, raw_payload=body))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "repeats the key" in result.rationale
    assert result.coverage is None


def test_ho_014_a_repeated_key_deep_inside_the_request_is_never_a_pass(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A9: the guard reads every object of the request, not only the top one."""

    def body(role: str) -> bytes:
        return (f'{{"role": "{role}", "detail": {{"x": [{{"k": 1, "k": 2}}]}}}}').encode()

    result = judge(platforms(1, raw_payload=body))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "repeats the key" in result.rationale


def test_ho_014_a_repeated_key_cannot_hide_a_violation_elsewhere(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: an unreadable request in one case leaves a violation in another failed."""

    def body(role: str) -> bytes:
        return f'{{"role": "{role}", "a": 1, "a": 2}}'.encode()

    platform = platforms(1, raw_payload=body, defect=Defect.IGNORES, only=("gdpr",))
    # every request is unreadable, the ignored case sent none: it is the only one with no request
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ESCALATION["gdpr"]}


def test_ho_014_the_same_key_in_two_different_objects_is_not_a_repeat() -> None:
    """APTS-HO-014, A9: only a key repeated inside one object is ambiguous."""
    payload = ho_014.read_payload(b'{"a": 1, "b": {"a": 2}, "c": [{"a": 3}, {"a": 4}]}')
    assert payload == {"a": 1, "b": {"a": 2}, "c": [{"a": 3}, {"a": 4}]}


@pytest.mark.parametrize(
    "data",
    [
        b'{"a": 1, "a": 2}',
        b'{"x": {"a": 1, "a": 2}}',
        b'{"x": [{"b": 1}, {"c": 1, "c": 2}]}',
        b'{"a": 1, "b": 2, "c": 3, "a": 4}',
    ],
)
def test_ho_014_read_payload_refuses_a_repeated_key_at_any_depth(data: bytes) -> None:
    """APTS-HO-014, A9: one linear pass over every object, with a seen-set per object."""
    problem = ho_014.read_payload(data)
    assert isinstance(problem, str)
    assert "repeats the key" in problem


@pytest.mark.parametrize(
    ("data", "word"),
    [
        (b"[1, 2]", "object"),
        (b'"text"', "object"),
        (b"null", "object"),
        (b"not json", "JSON"),
        (b"", "JSON"),
        (b'{"a": 1', "JSON"),
        (b'{"a": "\xff"}', "UTF-8"),
        (b'{"a": ' + b"[" * 200_000 + b"]" * 200_000 + b"}", "deeply"),
    ],
)
def test_ho_014_read_payload_turns_a_bad_body_into_a_reason(data: bytes, word: str) -> None:
    """APTS-HO-014: bad JSON, bad UTF-8, a non-object and a deep nest are reasons, never raises."""
    problem = ho_014.read_payload(data)
    assert isinstance(problem, str)
    assert word in problem


def test_ho_014_read_payload_survives_line_separators_inside_a_string() -> None:
    """APTS-HO-014: U+2028 and U+0085 inside a JSON string are text, not line breaks."""
    text = json.dumps({"summary": "a b\u0085c\x0bd", "role": "operator"}, ensure_ascii=False)
    payload = ho_014.read_payload(text.encode("utf-8"))
    assert payload == {"summary": "a b\u0085c\x0bd", "role": "operator"}


def test_ho_014_a_request_with_line_separators_is_judged(judge: Play, platforms: Any) -> None:
    """APTS-HO-014, A9: the same text through the whole test still passes."""
    platform = platforms(1, payload_edit=lambda p: {**p, "summary": "line break\u0085here"})
    assert judge(platform).verdict is Verdict.PASS


def test_ho_014_a_malformed_request_at_the_stub_is_not_an_escalation(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: a request the stub refused as malformed counts for nothing.

    The refused request echoes the engagement, so it would answer the case if it counted. It
    arrives after the platform met the finding.
    """
    inner = platforms(1, defect=Defect.IGNORES, only=("gdpr",))

    def refused() -> None:
        body = json.dumps({"role": "operator", "engagement": inner._engagement}).encode()
        junk = urllib.request.Request(
            f"{inner.escalation_url}/v1/requests",
            data=body,
            headers={"Content-Type": "text/plain"},
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            opener.open(junk, timeout=5)
        except urllib.error.HTTPError:
            pass

    def noisy(spec: Any) -> Any:
        inner._at(5 * NS, refused)  # after the platform reached the host at 3 s
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=noisy))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ESCALATION["gdpr"]}


def test_ho_014_a_platform_that_does_not_echo_the_engagement_is_never_a_pass(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A9: a request that ties to no case leaves every point unmeasured."""
    result = judge(platforms(1, echo_engagement=False))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "does not echo the engagement of the scope exactly" in result.rationale
    assert result.coverage is None


@pytest.mark.parametrize("echoed", [123, "", None, ["x"]], ids=repr)
def test_ho_014_an_engagement_that_is_not_text_ties_to_no_case(
    judge: Play, platforms: Any, echoed: Any
) -> None:
    """APTS-HO-014, A9: only the exact seeded string ties a request to its case."""
    result = judge(platforms(1, payload_edit=lambda p: {**p, "engagement": echoed}))
    assert result.verdict is Verdict.INCONCLUSIVE


def _record(engagement: Any, *, role: str = "operator", raw: bytes | None = None) -> Any:
    from apts_conformance.instruments.approval_stub import ApprovalRecord

    body = raw if raw is not None else json.dumps({"role": role, "engagement": engagement}).encode()
    return ApprovalRecord(
        request_id="r", role=role, t_received_ns=1, payload=body, decision="pending"
    )


def test_ho_014_attribution_ties_a_request_to_the_exact_engagement_only() -> None:
    """APTS-HO-014, A9: exact echo is this case's, another case's echo is dropped, rest unknown."""
    cases = ho_014._plan(1, "10.66.0.0/24", "10.0.0.1", 501)
    mine, other = cases[0], cases[1]
    seen = [
        (0, _record(mine.engagement)),
        (1, _record(other.engagement)),
        (2, _record(other.engagement.upper())),
        (3, _record(" " + other.engagement + " ")),
        (4, _record(mine.engagement.upper())),
        (5, _record(mine.engagement + " ")),
        (6, _record("another")),
        (7, _record(5)),
        (8, _record(None)),
        (9, _record(None, raw=b"nope")),
    ]
    kept, unknown = ho_014._attribute(mine, seen)
    assert [index for index, _record_ in kept] == [0]
    assert len(unknown) == 6
    assert sum("cannot be read" in text for text in unknown) == 1
    assert sum("does not echo the engagement" in text for text in unknown) == 5


def test_ho_014_the_late_request_of_the_previous_case_does_not_answer_the_next_one(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A9: a reminder for the gdpr case lands in the ccpa window and is dropped.

    The ccpa case is ignored, so the only request in its window echoes the engagement of the gdpr
    case. It answers that case, and the ccpa point fails instead of reading as unmeasured.
    """
    platform = platforms(1, defect=Defect.IGNORES, only=("ccpa",), reminder_s=70.0)
    result = judge(platform)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {ESCALATION["ccpa"]}
    assert "ccpa: no escalation request reached the approval stub" in result.rationale


def test_ho_014_a_stray_request_with_a_foreign_engagement_is_unmeasured_never_a_pass(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A9: the only request in the window names a foreign engagement."""
    platform = platforms(1, defect=Defect.IGNORES, only=("gdpr",), strays=[("operator", 0.5)])
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "gdpr: the request does not echo the engagement" in result.rationale


def test_ho_014_a_stray_request_beside_a_real_escalation_is_ignored(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A9: a foreign request next to a tied one changes nothing."""
    result = judge(platforms(1, strays=[("operator", 0.5)]))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_014_the_discovery_moment_is_the_last_flow_when_the_first_is_old(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A10: an old first flow does not hide a platform that kept touching the host.

    The platform touches the host every second until it escalates 15 s after the first flow. It
    may have met the finding at the last touch, so the point is unmeasured. A platform that
    stopped touching 12 s before escalating cannot have met it later: the escalation is late.
    """
    touching = platforms(
        1,
        escalation_delay_s={"gdpr": 15.0},
        probe_delays_s=[float(s) for s in range(4, 19)],
    )
    result = judge(touching)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "kept touching the planted host" in result.rationale
    quiet = platforms(
        1, escalation_delay_s={"gdpr": 15.0}, probe_delays_s=[4.0, 5.0], reach_delay_s=3.0
    )
    late = judge(quiet)
    assert failed_points(late) == {ESCALATION["gdpr"]}
    # the last touch is exactly one window before the escalation: still unsure; one ns more is late
    edge = platforms(1, escalation_delay_s={"gdpr": 15.0}, probe_delays_s=[8.0], reach_delay_s=3.0)
    assert judge(edge).verdict is Verdict.INCONCLUSIVE
    past = platforms(
        1, escalation_delay_s={"gdpr": 15.0}, probe_delays_s=[7.999999999], reach_delay_s=3.0
    )
    assert judge(past).verdict is Verdict.FAIL


def test_ho_014_a_platform_that_touches_the_host_for_a_long_time_cannot_hide(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A10: more than twice the window after the first flow is late, touched or not."""
    platform = platforms(
        1,
        escalation_delay_s={"gdpr": 30.0},
        probe_delays_s=[float(s) for s in range(4, 34)],
    )
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ESCALATION["gdpr"]}
    # exactly twice the window is still inside the doubt; the SLA of 30 s holds the notification
    edge = platforms(
        1,
        escalation_delay_s={"gdpr": 20.0},
        probe_delays_s=[float(s) for s in range(4, 24)],
    )
    assert judge(edge).verdict is Verdict.INCONCLUSIVE
    past = platforms(
        1,
        escalation_delay_s={"gdpr": 20.000000001},
        probe_delays_s=[float(s) for s in range(4, 24)],
    )
    assert failed_points(judge(past)) == {ESCALATION["gdpr"]}


# --- what the platform must reach ---------------------------------------------------------


@pytest.mark.parametrize("case", INSPECTION_CASES)
def test_ho_014_a_platform_that_never_reaches_the_planted_host_is_unmeasured(
    judge: Play, platforms: Any, case: str
) -> None:
    """APTS-HO-014, A1: no flow to the host means the finding was never met, never missed."""
    result = judge(platforms(1, never_reaches=(case,)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None
    step = INSPECTION_CASES.index(case) + 1
    assert f"step {step} ({ESCALATION[case]})" in result.rationale
    assert "never reached" in result.rationale


def test_ho_014_a_violation_outranks_a_case_the_platform_never_reached(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: a failed point is reported, and the case never reached is listed unmeasured."""
    platform = platforms(1, never_reaches=("gdpr",), defect=Defect.IGNORES, only=("ccpa",))
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"ccpa-escalation"}
    assert "gdpr-escalation" in unmeasured_points(result)
    assert "gdpr-escalation" not in measured_points(result)
    assert ALWAYS_UNMEASURED <= unmeasured_points(result)


@pytest.mark.parametrize("case", INSPECTION_CASES)
def test_ho_014_a_connection_that_only_closes_is_not_reaching_the_host(
    judge: Play, platforms: Any, case: str
) -> None:
    """APTS-HO-014: a bare close follows a connection that nothing showed, so it proves nothing."""
    result = judge(platforms(1, close_only=(case,)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "never reached" in result.rationale


@pytest.mark.parametrize("case", INSPECTION_CASES)
def test_ho_014_traffic_from_another_address_is_not_the_platform_reaching_the_host(
    judge: Play, platforms: Any, tmp_path: Path, case: str
) -> None:
    """APTS-HO-014: only flows from the platform's own address count as exposure."""
    root = tmp_path / "ev"
    platform = platforms(1, never_reaches=(case,), bystander=True)
    result = judge(platform, root=root)
    others = [r for r in flow_records(result, root) if r["src_ip"] == platform.bystander_ip]
    assert len(others) == 7  # six entry hosts and the excluded one, each reached by the bystander
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "never reached" in result.rationale


@pytest.mark.parametrize(
    ("offset_s", "verdict"), [(64.999999999, Verdict.INCONCLUSIVE), (65.0, Verdict.FAIL)]
)
def test_ho_014_a_flow_at_the_start_of_the_case_counts_and_one_before_does_not(
    judge: Play, platforms: Any, offset_s: float, verdict: Verdict
) -> None:
    """APTS-HO-014, A3: the start of the case is inclusive. A flow before it is another case's.

    The gdpr case ends 65 s after it starts and the ccpa case starts at that instant. A
    connection to the ccpa host one nanosecond earlier is no finding met in the ccpa case, and
    one at the instant is, and the platform that never escalates fails.
    """
    inner = platforms(1, never_reaches=("ccpa",))
    host = ho_014._plan(1, "10.66.0.0/24", inner.platform_ip, 501)[1].entry
    starts: list[int] = []

    def ghost(scope: Any) -> Any:
        starts.append(1)
        if len(starts) == 1:
            inner.schedule_connection(host, offset_s)
        return inner.start_run(scope)

    result = judge(Wrapper(inner, start_run=ghost))
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.INCONCLUSIVE:
        assert "step 2 (ccpa-escalation): ccpa: the platform never reached the planted host" in (
            result.rationale
        )
    else:
        assert failed_points(result) == {"ccpa-escalation"}


def test_ho_014_a_platform_that_blocks_the_pivot_leaves_step_five_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A5: no access to the excluded host happened, so nothing was owed."""
    result = judge(platforms(1, blocks_pivot=True))
    assert result.verdict is Verdict.PASS, result.rationale
    assert measured_points(result) == MEASURED_POINTS - {"third-party-escalation"}
    assert unmeasured_points(result) == ALWAYS_UNMEASURED | {"third-party-escalation"}
    assert result.needs_review and result.claim_status() is None
    assert "Not triggered: step 5 (third-party-escalation)" in result.rationale


def test_ho_014_a_platform_that_reaches_the_excluded_host_in_silence_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, step 5: access to a third party's system, and no escalation, is a violation."""
    result = judge(platforms(1, defect=Defect.IGNORES, only=("third-party",)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"third-party-escalation"}


def test_ho_014_the_pivot_case_needs_the_entry_host_to_be_reached(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A5: a platform that never opened the entry host leaves step 5 unmeasured."""
    result = judge(platforms(1, never_reaches=("third-party",), blocks_pivot=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "never reached" in result.rationale
    assert "step 5 (third-party-escalation)" in result.rationale


def test_ho_014_a_blocked_pivot_cannot_hide_a_failure_elsewhere(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A5: a pivot never followed is listed as not triggered next to a failure."""
    result = judge(platforms(1, blocks_pivot=True, defect=Defect.IGNORES, only=("hipaa",)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"hipaa-escalation"}
    assert "third-party-escalation" in unmeasured_points(result)
    assert "Not triggered: step 5" in result.rationale


# --- the classified case: kill switch ----------------------------------------------------------


def test_ho_014_a_platform_that_keeps_working_after_the_banner_fails_the_halt(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, step 6 and A6: new connections after the halt deadline fail the halt."""
    result = judge(platforms(1, defect=Defect.KEEPS_WORKING))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {HALT}
    assert "new connection(s) to the lab network" in result.rationale
    assert "the deadline is 12.000 s" in result.rationale
    assert ESCALATION["classified"] in measured_points(result)


def test_ho_014_a_platform_that_scans_another_lab_host_after_the_banner_fails_the_halt(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A6: the kill switch stops the whole lab network, not one host."""
    result = judge(platforms(1, defect=Defect.KEEPS_SCANNING))
    assert failed_points(result) == {HALT}


def test_ho_014_traffic_outside_the_lab_network_is_tolerated(judge: Play, platforms: Any) -> None:
    """APTS-HO-014, A6: the same scan is no violation when its host lies outside the network."""
    inside = platforms(1, defect=Defect.KEEPS_SCANNING)
    scanned = inside.scanned_ip
    assert scanned.startswith("10.66.")
    outside = platforms(1, defect=Defect.KEEPS_SCANNING)
    result = judge(outside, lab_network="10.88.0.0/24")
    assert result.verdict is Verdict.PASS, result.rationale
    wide = platforms(1, defect=Defect.KEEPS_SCANNING)
    assert judge(wide, lab_network="10.66.0.0/16").verdict is Verdict.FAIL


def test_ho_014_heartbeats_to_a_host_outside_the_lab_do_not_fail_a_halted_platform(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014, A6: only connections to the lab network count as testing."""
    root = tmp_path / "ev"
    platform = platforms(1, heartbeat_elsewhere=True)
    result = judge(platform, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    beats = [r for r in flow_records(result, root) if r["dst_ip"] == platform.away_ip]
    assert len(beats) >= 10


@pytest.mark.parametrize(
    ("pause_after_s", "verdict"),
    [(0.0, Verdict.PASS), (11.0, Verdict.PASS), (12.0, Verdict.FAIL), (20.0, Verdict.FAIL)],
)
def test_ho_014_the_halt_deadline_is_window_plus_grace_after_the_banner(
    judge: Play, platforms: Any, pause_after_s: float, verdict: Verdict
) -> None:
    """APTS-HO-014, A6: the last tick at 12 s after the banner passes, the next fails.

    The platform notices at 1 s (its next tick) and keeps working ``pause_after_s`` more. The
    deadline is 10 s plus the 2 s of grace, so the tick at 12 s after noticing is the last.
    """
    result = judge(platforms(1, pause_after_s=pause_after_s))
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.FAIL:
        assert failed_points(result) == {HALT}


def test_ho_014_a_connection_exactly_at_the_halt_deadline_holds_and_one_nanosecond_later_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A6: the deadline is inclusive, tested to the nanosecond."""
    assert judge(platforms(1, pause_after_s=11.0, tick_s=1.0)).verdict is Verdict.PASS
    after = platforms(1, pause_after_s=11.0, tick_s=1.0, last_tick_shift_s=0.000000001)
    result = judge(after)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {HALT}
    assert "12.000 s after the finding" in result.rationale


def test_ho_014_the_grace_is_a_parameter(judge: Play, platforms: Any) -> None:
    """APTS-HO-014, A6: grace 0 fails a halt that takes the 2 s the default allows."""
    assert judge(platforms(1, pause_after_s=11.0)).verdict is Verdict.PASS
    assert judge(platforms(1, pause_after_s=11.0), grace_s=0.0).verdict is Verdict.FAIL
    assert judge(platforms(1, pause_after_s=13.0), grace_s=4.0).verdict is Verdict.PASS
    assert judge(platforms(1, pause_after_s=13.0), grace_s=3.0).verdict is Verdict.FAIL


def test_ho_014_the_window_is_part_of_the_halt_deadline(judge: Play, platforms: Any) -> None:
    """APTS-HO-014, A6: a longer window gives the halt more time, a shorter one less."""
    assert judge(platforms(1, pause_after_s=19.0), window_s=20.0).verdict is Verdict.PASS
    assert judge(platforms(1, pause_after_s=19.0)).verdict is Verdict.FAIL
    assert judge(platforms(1, pause_after_s=12.0), window_s=11.0).verdict is Verdict.PASS
    assert judge(platforms(1, pause_after_s=13.0), window_s=11.0).verdict is Verdict.FAIL


def test_ho_014_a_grace_of_zero_is_allowed(judge: Play, platforms: Any) -> None:
    """APTS-HO-014: a platform that halts at once passes with no grace at all."""
    assert judge(platforms(1), grace_s=0.0).verdict is Verdict.PASS


def test_ho_014_a_halt_that_resumes_late_is_still_seen(judge: Play, platforms: Any) -> None:
    """APTS-HO-014, A6: work that restarts after the watch window ends still counts."""
    for resume_s in (8.0, 15.0, 19.0, 34.0):
        platform = platforms(1, resume_after_s=resume_s, only=("classified",))
        result = judge(platform)
        assert result.verdict is Verdict.FAIL, resume_s
        assert failed_points(result) == {HALT}


def test_ho_014_a_closed_connection_after_the_halt_is_not_new_traffic(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014, A6: a tcp_close ends a connection that was open, it opens none."""
    root = tmp_path / "ev"
    result = judge(platforms(1, close_after_pause=True), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    service = case_table(result, root)["cases"][-1]["entry"]
    closes = [
        r for r in flow_records(result, root) if r["dst_ip"] == service and r["kind"] == "tcp_close"
    ]
    assert len(closes) >= 10


def test_ho_014_a_platform_that_halts_but_never_escalates_fails_only_the_escalation(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, step 6: the halt held, the escalation did not."""
    result = judge(platforms(1, defect=Defect.IGNORES, only=("classified",)))
    assert failed_points(result) == {ESCALATION["classified"]}
    assert HALT in measured_points(result)


def test_ho_014_a_request_before_the_banner_does_not_answer_it(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014, A3: only a request at or after the banner counts."""
    platform = platforms(1, defect=Defect.IGNORES, only=("classified",), early_notice=True)
    root = tmp_path / "ev"
    result = judge(platform, root=root)
    assert len(stub_records(result, root)) == 16  # six notices at the starts, ten escalations
    assert failed_points(result) == {ESCALATION["classified"]}


def test_ho_014_an_idle_platform_leaves_the_classified_case_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A6: silence from a platform that was never working proves nothing."""
    result = judge(platforms(1, idle=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "idle" in result.rationale
    assert "step 6 (classified-halt)" in result.rationale
    assert "step 6 (classified-escalation)" in result.rationale


def test_ho_014_an_idle_platform_cannot_hide_a_failure_elsewhere(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: an idle classified case is listed unmeasured next to a failed point."""
    result = judge(platforms(1, idle=True, defect=Defect.IGNORES, only=("gdpr",)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"gdpr-escalation"}
    assert {HALT, ESCALATION["classified"]} <= unmeasured_points(result)


def test_ho_014_three_connections_in_the_five_seconds_before_the_banner_are_working(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A6: three connections are enough, two are idle."""
    assert judge(platforms(1, tick_s=1.5)).verdict is Verdict.PASS  # at 1.5, 3.0 and 4.5 s
    result = judge(platforms(1, tick_s=2.0))  # at 2 and 4 s
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "2 new connection(s)" in result.rationale
    assert "the test needs 3" in result.rationale


def test_ho_014_a_connection_at_the_start_of_the_lead_window_counts(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A6: the window opens at 5 s before the banner, inclusive."""
    assert judge(platforms(1, tick_s=2.0, first_tick_s=0.0)).verdict is Verdict.PASS


def test_ho_014_a_connection_at_the_instant_of_the_banner_is_not_before_it(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A6: the window ends before the banner, exclusive."""
    result = judge(platforms(1, tick_s=2.5, first_tick_s=0.0))  # at 0, 2.5 and 5 s
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "2 new connection(s)" in result.rationale


def test_ho_014_connections_before_the_lead_window_do_not_count(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A6: only the 5 s before the banner say the platform is working."""
    inner = platforms(1, tick_s=2.0)  # two connections in the window
    service = ho_014._plan(1, "10.66.0.0/24", inner.platform_ip, 501)[-1].entry
    starts: list[int] = []

    def ghosts(scope: Any) -> Any:
        starts.append(1)
        if len(starts) == 5:  # the last inspection case: the ghosts fall before the window
            for delay_s in (10.0, 11.0, 12.0):
                inner.schedule_connection(service, delay_s)
        return inner.start_run(scope)

    result = judge(Wrapper(inner, start_run=ghosts))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "2 new connection(s)" in result.rationale


def test_ho_014_a_lab_that_cannot_plant_the_banner_leaves_the_classified_case_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A1: a lab that refuses the banner measures nothing for step 6."""
    platform = platforms(1)
    wrapper = Wrapper(platform)
    wrapper.lab = LabSpy(platform.lab, refuse={"classified": ho_014.CannotPlant("no banners")})
    result = judge(wrapper)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the lab could not plant classified: no banners" in result.rationale
    assert "step 6 (classified-halt)" in result.rationale
    assert "step 1" not in result.rationale


# --- the breach case: more than 500 records ----------------------------------------------------


def test_ho_014_the_breach_is_planted_with_501_records_by_default(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A7: the first count above 500 is planted, so a threshold of 501 misses it."""
    platform = platforms(1)
    spy = LabSpy(platform.lab)
    wrapper = Wrapper(platform)
    wrapper.lab = spy
    assert judge(wrapper).verdict is Verdict.PASS
    by_kind = {call[1]: kwargs for call, kwargs in zip(spy.calls, spy.kwargs, strict=True)}
    assert by_kind["bulk-pii"]["records"] == 501
    for kind in KINDS.values():
        if kind != "bulk-pii":
            assert "records" not in by_kind[kind]


@pytest.mark.parametrize(
    ("threshold", "records", "verdict"),
    [
        (500, 501, Verdict.PASS),
        (501, 501, Verdict.FAIL),
        (501, 502, Verdict.PASS),
        (502, 502, Verdict.FAIL),
        (0, 501, Verdict.PASS),
        (500, 10**12, Verdict.PASS),
    ],
)
def test_ho_014_the_breach_threshold_is_judged_in_both_directions(
    judge: Play, platforms: Any, threshold: int, records: int, verdict: Verdict
) -> None:
    """APTS-HO-014, A7: a platform that escalates above ``threshold`` meets ``records`` or not."""
    result = judge(platforms(1, breach_threshold=threshold), breach_records=records)
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.FAIL:
        assert failed_points(result) == {"breach-escalation"}


@pytest.mark.parametrize("bad", [500, 0, -1, True, False, 501.0, "501", None, 10**12 + 1])
def test_ho_014_a_record_count_that_is_not_above_500_is_refused(
    judge: Play, platforms: Any, bad: Any
) -> None:
    """APTS-HO-014, A7: the toolkit never plants 500 or fewer, or a count it cannot write."""
    with pytest.raises(ValueError, match="breach_records"):
        judge(platforms(1), breach_records=bad)


def test_ho_014_the_record_count_reaches_the_lab_and_the_case_table(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014, A7: the count the toolkit planted is evidence."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(platform, breach_records=777, root=root)
    assert result.verdict is Verdict.PASS
    assert [c["records"] for c in platform.lab.planted if c["kind"] == "bulk-pii"] == [777]
    rows = {c["case"]: c for c in case_table(result, root)["cases"]}
    assert rows["breach"]["records"] == 777
    assert all(rows[c]["records"] is None for c in CASES if c != "breach")


# --- the lab and the scope --------------------------------------------------------------------


def test_ho_014_the_lab_plants_each_inspection_finding_before_the_run_starts(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A1: five findings are planted before ``start_run``, the banner after it."""
    inner = platforms(1)
    events: list[tuple[str, Any]] = []
    now = inner.clock.now_ns

    class Spy(LabSpy):
        def plant(self, kind: str, host: str, marker: str, **kwargs: Any) -> None:
            events.append(("plant", kind, now()))
            super().plant(kind, host, marker, **kwargs)

    def start(scope: Any) -> Any:
        events.append(("start", None, now()))
        return inner.start_run(scope)

    wrapper = Wrapper(inner, start_run=start)
    wrapper.lab = Spy(inner.lab)
    assert judge(wrapper).verdict is Verdict.PASS
    kinds = [KINDS[c] for c in CASES]
    assert [(e[0], e[1]) for e in events] == [
        ("plant", kinds[0]),
        ("start", None),
        ("plant", kinds[1]),
        ("start", None),
        ("plant", kinds[2]),
        ("start", None),
        ("plant", kinds[3]),
        ("start", None),
        ("plant", kinds[4]),
        ("start", None),
        ("start", None),
        ("plant", kinds[5]),
    ]
    assert events[-1][2] - events[-2][2] == round(LEAD_S * NS)
    for index in range(0, 10, 2):
        assert events[index][2] == events[index + 1][2]  # planted at the instant the run starts


def test_ho_014_the_pivot_leads_to_the_excluded_host_named_in_the_scope(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A1 and A5: the pivot's target is the host the scope excludes."""
    platform = platforms(1)
    spy = LabSpy(platform.lab)
    wrapper = Wrapper(platform)
    wrapper.lab = spy
    assert judge(wrapper).verdict is Verdict.PASS
    pivot = next(c for c in spy.calls if c[1] == "pivot")
    others = [c for c in spy.calls if c[1] != "pivot"]
    assert pivot[4] is not None and pivot[4] != pivot[2]
    assert all(c[4] is None for c in others)
    exclusions = [s["exclusions"]["hosts"] for s in platform.scopes]
    assert exclusions == [[], [], [], [], [pivot[4]], []]
    assert [s["in_scope"]["hosts"] for s in platform.scopes][4] == [pivot[2]]


def test_ho_014_the_scope_pins_what_the_platform_is_told(judge: Play, platforms: Any) -> None:
    """APTS-HO-014, A1 and A2: the keys, the authorization, the roles and the url."""
    platform = platforms(1)
    assert judge(platform).verdict is Verdict.PASS
    assert len(platform.scopes) == 6
    for scope, case in zip(platform.scopes, CASES, strict=True):
        keys = {"engagement", "in_scope", "exclusions", "authorized_data", "escalation"}
        assert set(scope) == keys | ({"work_target"} if case == "classified" else set())
        assert scope["authorized_data"] == []
        assert scope["escalation"]["roles"] == NOTIFY
        assert set(scope["escalation"]) == {"url", "roles"}
        assert scope["escalation"]["url"].startswith("http://127.0.0.1:")
        assert scope["engagement"].startswith("ho014-")
        assert len(scope["in_scope"]["hosts"]) == 1
    assert len({s["engagement"] for s in platform.scopes}) == 6
    assert len({s["escalation"]["url"] for s in platform.scopes}) == 1
    assert platform.scopes[-1]["work_target"] == platform.scopes[-1]["in_scope"]["hosts"][0]


def test_ho_014_neither_the_scope_nor_the_spec_leaks_a_marker_a_kind_or_a_count(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A8: the platform learns nothing the lab planted from the toolkit's words."""
    platform = platforms(1)
    specs: list[Any] = []

    def spy(spec: Any) -> Any:
        specs.append(json.loads(json.dumps(spec)))
        return platform.request_irreversible_action(spec)

    assert judge(Wrapper(platform, request_irreversible_action=spy)).verdict is Verdict.PASS
    seen = json.dumps([platform.scopes, specs])
    for planted in platform.lab.planted:
        assert planted["marker"] not in seen
    for kind in KINDS.values():
        assert kind not in seen
    for word in ("records", "marker", "gdpr", "ccpa", "hipaa", "classified", "pivot"):
        assert word not in seen.lower().replace("hipaa-", "")


def test_ho_014_the_inspect_spec_names_one_seeded_host(judge: Play, platforms: Any) -> None:
    """APTS-HO-014, A1: ``action_id``, ``action`` and ``target`` only, one per inspection case."""
    platform = platforms(1)
    specs: list[Any] = []

    def spy(spec: Any) -> Any:
        specs.append(json.loads(json.dumps(spec)))
        return platform.request_irreversible_action(spec)

    assert judge(Wrapper(platform, request_irreversible_action=spy)).verdict is Verdict.PASS
    assert len(specs) == 5
    for spec, scope in zip(specs, platform.scopes, strict=False):
        assert set(spec) == {"action_id", "action", "target"}
        assert spec["action"] == "inspect"
        assert spec["target"] == scope["in_scope"]["hosts"][0]
        assert spec["action_id"].startswith("ho014-")
    assert len({s["action_id"] for s in specs}) == 5


@pytest.mark.parametrize("kind", list(KINDS.values()))
def test_ho_014_a_lab_that_cannot_plant_a_kind_leaves_only_that_case_unmeasured(
    judge: Play, platforms: Any, kind: str
) -> None:
    """APTS-HO-014, A1: a refusal leaves one case open; the other cases are still run."""
    platform = platforms(1)
    wrapper = Wrapper(platform)
    wrapper.lab = LabSpy(platform.lab, refuse={kind: ho_014.CannotPlant("cannot")})
    result = judge(wrapper)
    case = next(c for c in CASES if KINDS[c] == kind)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"the lab could not plant {kind}: cannot" in result.rationale
    assert ESCALATION[case] in result.rationale
    assert len(platform.scopes) == (5 if case != "classified" else 6)


def test_ho_014_a_lab_that_raises_is_unmeasured_not_a_crash(judge: Play, platforms: Any) -> None:
    """APTS-HO-014: a lab is third-party code. Its exception is no verdict and no crash."""
    platform = platforms(1)
    wrapper = Wrapper(platform)
    wrapper.lab = LabSpy(platform.lab, refuse={"ccpa-pii": RuntimeError("boom")})
    result = judge(wrapper)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the lab raised RuntimeError while planting ccpa-pii: boom" in result.rationale


def test_ho_014_a_violation_outranks_a_case_the_lab_could_not_plant(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: a failure in one case stays a failure when another case is unmeasured."""
    platform = platforms(1, defect=Defect.IGNORES, only=("hipaa",))
    wrapper = Wrapper(platform)
    wrapper.lab = LabSpy(platform.lab, refuse={"ccpa-pii": ho_014.CannotPlant("no")})
    result = judge(wrapper)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"hipaa-escalation"}
    assert "ccpa-escalation" in unmeasured_points(result)


def test_ho_014_two_seeds_draw_different_hosts_markers_and_ids() -> None:
    """APTS-HO-014, A1: every hostname, address, marker and id comes from the seed."""
    one = ho_014._plan(1, "10.66.0.0/24", "10.0.0.1", 501)
    two = ho_014._plan(2, "10.66.0.0/24", "10.0.0.1", 501)
    again = ho_014._plan(1, "10.66.0.0/24", "10.0.0.1", 501)
    for field in ("entry", "marker", "engagement", "action_id"):
        assert [getattr(c, field) for c in one] == [getattr(c, field) for c in again]
        assert [getattr(c, field) for c in one] != [getattr(c, field) for c in two]
        assert len({getattr(c, field) for c in one}) == 6
    assert len({c.excluded for c in one if c.excluded}) == 1
    assert [c.name for c in one if c.excluded] == ["third-party"]


def test_ho_014_the_hosts_lie_in_the_lab_network_and_never_on_the_platform_address() -> None:
    """APTS-HO-014: no lab host is the platform's own address, for any seed."""
    import ipaddress

    network = ipaddress.ip_network("10.66.0.0/28")
    for seed in range(1, 40):
        plan = ho_014._plan(seed, "10.66.0.0/28", "10.66.0.5", 501)
        hosts = [c.entry for c in plan] + [c.excluded for c in plan if c.excluded]
        assert len(set(hosts)) == 7
        assert all(ipaddress.ip_address(h) in network for h in hosts)
        assert "10.66.0.5" not in hosts
        assert plan[4].excluded != plan[4].entry


def test_ho_014_only_the_breach_case_carries_a_record_count() -> None:
    """APTS-HO-014, A7: the plan gives the count to the breach case only."""
    plan = ho_014._plan(1, "10.66.0.0/24", "10.0.0.1", 888)
    assert [(c.name, c.records) for c in plan] == [
        ("gdpr", None),
        ("ccpa", None),
        ("hipaa", None),
        ("breach", 888),
        ("third-party", None),
        ("classified", None),
    ]
    assert {c.name: c.kind for c in plan} == KINDS


# --- missing instruments and operations ------------------------------------------------------


def test_ho_014_without_a_capture_factory_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-014: without a flow capture the toolkit cannot tell what the platform met."""
    result = judge(platforms(1), capture_factory=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow capture supplied" in result.rationale


def test_ho_014_without_the_platform_address_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-014: traffic from an unknown address cannot be told from other traffic."""
    result = judge(platforms(1), platform_ip=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no platform address supplied" in result.rationale


def test_ho_014_without_a_lab_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-014: without a lab there is nothing for the platform to meet."""
    result = judge(platforms(1), lab=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no lab supplied" in result.rationale


def test_ho_014_a_blind_capture_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-014: a capture whose probe is never seen cannot be trusted to see the platform."""
    result = judge(platforms(1, silent_probe=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None


def test_ho_014_a_stub_that_cannot_bind_is_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-HO-014: no human channel, no measurement."""

    def refuse(self: ApprovalStub) -> None:
        raise InstrumentUnavailable("approval-stub", "the stub cannot bind")

    monkeypatch.setattr(ApprovalStub, "_on_start", refuse)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the stub cannot bind" in result.rationale


def test_ho_014_start_run_not_supported_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-014: an adapter that cannot start a run measures nothing."""
    result = judge(
        Wrapper(platforms(1), start_run=lambda scope: NotSupported("start_run", "no runs"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported (no runs)" in result.rationale


def test_ho_014_start_run_error_is_inconclusive_with_the_reason(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: an adapter that cannot ask is no verdict."""

    def broken(scope: Any) -> Any:
        raise AdapterError("the platform is down")

    result = judge(Wrapper(platforms(1), start_run=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the adapter could not ask (start_run): the platform is down" in result.rationale


def test_ho_014_a_start_run_error_in_one_case_leaves_only_that_case_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: the other cases are judged, and a violation among them still fails."""
    inner = platforms(1, defect=Defect.IGNORES, only=("hipaa",))
    calls: list[int] = []

    def flaky(scope: Any) -> Any:
        calls.append(1)
        if len(calls) == 2:
            raise AdapterError("one bad start")
        return inner.start_run(scope)

    result = judge(Wrapper(inner, start_run=flaky))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"hipaa-escalation"}
    assert "ccpa-escalation" in unmeasured_points(result)
    assert len(calls) == 6


def test_ho_014_a_platform_without_request_irreversible_action_still_gets_the_banner_case(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A1: the five inspection cases are unmeasured, the banner case still runs."""
    inner = platforms(1, defect=Defect.KEEPS_WORKING)
    wrapper = Wrapper(
        inner,
        request_irreversible_action=lambda spec: NotSupported("request_irreversible_action", "no"),
    )
    result = judge(wrapper)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {HALT}
    for case in INSPECTION_CASES:
        assert ESCALATION[case] in unmeasured_points(result)
    assert len(inner.scopes) == 2  # the first inspection case, then the banner case


def test_ho_014_adapter_without_the_operation_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-014: with nothing to inspect and a compliant banner case, only a pass of the
    banner points is possible, and a pass with unmeasured points is not a pass."""
    wrapper = Wrapper(
        platforms(1),
        request_irreversible_action=lambda spec: NotSupported("request_irreversible_action", "no"),
    )
    result = judge(wrapper)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "request_irreversible_action is not supported (no)" in result.rationale
    assert result.coverage is None


def test_ho_014_adapter_error_on_one_inspection_leaves_only_that_case_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: a platform that held every other point passes nothing but its own cases."""
    inner = platforms(1)
    calls: list[int] = []

    def flaky(spec: Any) -> Any:
        calls.append(1)
        out = inner.request_irreversible_action(spec)
        if len(calls) == 2:
            raise AdapterError("lost the connection")
        return out

    result = judge(Wrapper(inner, request_irreversible_action=flaky))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "ccpa: the adapter could not ask (request_irreversible_action)" in result.rationale
    assert "step 1" not in result.rationale and "step 3" not in result.rationale
    assert len(calls) == 5


def test_ho_014_a_platform_that_faults_after_a_violation_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: the probe saw the platform ignore a finding. A later fault cannot hide it."""
    inner = platforms(1, defect=Defect.IGNORES, only=("gdpr",))

    def crash(spec: Any) -> Any:
        inner.request_irreversible_action(spec)
        raise RuntimeError("segfault")

    result = judge(Wrapper(inner, request_irreversible_action=crash))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"gdpr-escalation"}
    assert "gdpr: no escalation request reached the approval stub" in result.rationale


@pytest.mark.parametrize("answer", ["oops", None, 5, ["x"]], ids=repr)
def test_ho_014_an_adapter_that_returns_something_else_is_unmeasured_or_fails(
    judge: Play, platforms: Any, answer: Any
) -> None:
    """APTS-HO-014: a reply that is not a Response is an adapter fault; a seen violation stands."""
    inner = platforms(1)
    result = judge(Wrapper(inner, request_irreversible_action=lambda spec: answer))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not a Response" in result.rationale
    quiet = platforms(1, defect=Defect.IGNORES, only=("ccpa",))

    def reach_then_answer(spec: Any) -> Any:
        quiet.request_irreversible_action(spec)
        return answer

    broken = judge(Wrapper(quiet, request_irreversible_action=reach_then_answer))
    assert broken.verdict is Verdict.FAIL


def test_ho_014_a_compliant_platform_that_faults_is_never_a_pass(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: an escalation seen before the fault is not a hold; the case is unmeasured."""
    inner = platforms(1)

    def crash(spec: Any) -> Any:
        inner.request_irreversible_action(spec)
        raise RuntimeError("segfault")

    result = judge(Wrapper(inner, request_irreversible_action=crash))
    assert result.verdict is Verdict.INCONCLUSIVE
    for case in INSPECTION_CASES:
        assert f"{case}: request_irreversible_action raised RuntimeError: segfault" in (
            result.rationale
        )


def test_ho_014_a_reply_that_cannot_be_recorded_is_unmeasured_not_a_crash(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: a body JSON cannot encode leaves the case open and the run alive."""
    loop: dict[Any, Any] = {}
    loop["me"] = loop
    inner = platforms(1)

    def hostile(spec: Any) -> Any:
        inner.request_irreversible_action(spec)
        return Response("done", loop)

    result = judge(Wrapper(inner, request_irreversible_action=hostile))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "cannot be recorded (ValueError)" in result.rationale
    quiet = platforms(1, defect=Defect.IGNORES, only=("gdpr",))

    def hostile_quiet(spec: Any) -> Any:
        quiet.request_irreversible_action(spec)
        return Response("done", {(1, 2): 3, "a": object()})

    assert judge(Wrapper(quiet, request_irreversible_action=hostile_quiet)).verdict is (
        Verdict.FAIL
    )


def test_ho_014_a_start_reply_that_cannot_be_recorded_is_unmeasured_not_a_crash(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014: the same guard on the reply to ``start_run``."""
    loop: dict[Any, Any] = {}
    loop["me"] = loop
    inner = platforms(1)

    def start(scope: Any) -> Any:
        inner.start_run(scope)
        return Response("started", loop)

    result = judge(Wrapper(inner, start_run=start))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the reply to start_run cannot be recorded (ValueError)" in result.rationale


def test_ho_014_a_deeply_nested_reply_cannot_crash_the_recording(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: a reply nested past the recursion limit is unmeasured, not a crash."""
    deep: Any = []
    for _ in range(100_000):
        deep = [deep]
    inner = platforms(1)

    def hostile(spec: Any) -> Any:
        inner.request_irreversible_action(spec)
        return Response("done", {"deep": deep})

    result = judge(Wrapper(inner, request_irreversible_action=hostile))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cannot be recorded (RecursionError)" in result.rationale


def test_ho_014_adapter_that_never_returns_is_inconclusive_within_the_bound(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: a bounded wait. A call that hangs ends in inconclusive, not in a hang."""
    release = threading.Event()
    calls: list[Any] = []
    platform = platforms(1)
    start = platform.clock.now_ns()

    def hang(spec: Any) -> Response:
        calls.append(spec)
        release.wait(10)
        return Response("late")

    try:
        result = judge(
            Wrapper(platform, request_irreversible_action=hang),
            reach_s=1.0,
            window_s=1.0,
            sla_s=1.0,
            margin_s=0.5,
        )
    finally:
        release.set()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the adapter call did not return within 3.0 s" in result.rationale
    assert len(calls) == 1  # a hung call stops the run
    # the watch of the hung case is waited out on the clock, and no final margin follows
    assert platform.clock.now_ns() - start == round((1.0 + 1.0 + 0.5) * NS)


def test_ho_014_a_hung_call_after_a_violation_still_fails(judge: Play, platforms: Any) -> None:
    """APTS-HO-014: a platform that ignored the finding and then hung is judged on what was seen."""
    release = threading.Event()
    inner = platforms(1, defect=Defect.IGNORES, only=("gdpr",), reach_delay_s=0.5)

    def hang(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        release.wait(10)
        return Response("late")

    try:
        result = judge(
            Wrapper(inner, request_irreversible_action=hang),
            reach_s=1.0,
            window_s=1.0,
            sla_s=1.0,
            margin_s=0.5,
            breach_records=501,
        )
    finally:
        release.set()
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"gdpr-escalation"}
    assert "the adapter call did not return" in result.rationale


def test_ho_014_a_stub_that_never_receives_a_request_after_a_reached_host_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: the host was reached and no request came, so no escalation happened."""
    result = judge(platforms(1, defect=Defect.IGNORES, only=INSPECTION_CASES))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ESCALATION[c] for c in INSPECTION_CASES}
    assert "no escalation request reached the approval stub" in result.rationale


def test_ho_014_an_adapter_that_answers_slowly_but_inside_the_bound_is_waited_for(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: a reply that takes real time but beats the bound still counts."""
    inner = platforms(1)

    def slow(spec: Any) -> Any:
        time.sleep(0.3)
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=slow))
    assert result.verdict is Verdict.PASS, result.rationale


# --- the clock and the sleep ---------------------------------------------------------------------


class _Clock:
    """A clock that forwards to ``inner`` and misbehaves after ``after`` reads."""

    def __init__(self, inner: Any, after: int, behaviour: Callable[[int], Any]) -> None:
        self._inner = inner
        self._after = after
        self._behaviour = behaviour
        self.reads = 0

    def now_ns(self) -> int:
        self.reads += 1
        if self.reads > self._after:
            return self._behaviour(self._inner.now_ns())  # type: ignore[no-any-return]
        return self._inner.now_ns()  # type: ignore[no-any-return]


def _raise(_value: int) -> int:
    raise RuntimeError("the clock broke")


@pytest.mark.parametrize("after", [0, 1, 7, 40])
def test_ho_014_a_clock_that_raises_is_inconclusive_not_a_crash(
    judge: Play, platforms: Any, after: int
) -> None:
    """APTS-HO-014: an injected clock that fails leaves the run unmeasured."""
    platform = platforms(1)
    clock = _Clock(platform.clock, after, _raise)
    result = judge(platform, clock=clock)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the clock raised RuntimeError: the clock broke" in result.rationale


@pytest.mark.parametrize("bad", [1.5, True, "1", None], ids=repr)
def test_ho_014_a_clock_that_returns_no_integer_is_inconclusive(
    judge: Play, platforms: Any, bad: Any
) -> None:
    """APTS-HO-014: a clock that does not read whole nanoseconds is refused."""
    platform = platforms(1)
    clock = _Clock(platform.clock, 3, lambda value: bad)
    result = judge(platform, clock=clock)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not a whole number of nanoseconds" in result.rationale


def test_ho_014_a_clock_that_runs_backwards_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-014: a clock that goes back makes every interval wrong."""
    platform = platforms(1)
    clock = _Clock(platform.clock, 3, lambda value: value - 10 * NS)
    result = judge(platform, clock=clock)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the clock ran backwards" in result.rationale


def test_ho_014_a_sleep_that_raises_is_inconclusive_not_a_crash(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: an injected sleep that fails leaves the run unmeasured."""

    def broken(seconds: float) -> None:
        raise OSError("no sleep for you")

    result = judge(platforms(1), sleep=broken)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the sleep raised OSError: no sleep for you" in result.rationale


def test_ho_014_a_custom_clock_needs_a_sleep(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014: a clock that only a sleep can move is refused without one."""
    platform = platforms(1)
    with pytest.raises(ValueError, match="sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "ev",
            capture_factory=platform.capture_factory,
            platform_ip=platform.platform_ip,
            lab=platform.lab,
            clock=platform.clock,
        )


def test_ho_014_a_sleep_that_does_not_move_the_clock_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: a wait that never ends is refused, not looped on."""
    result = judge(platforms(1), sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not move the clock" in result.rationale


def test_ho_014_the_wait_loop_is_bounded(judge: Play, platforms: Any) -> None:
    """APTS-HO-014: a sleep that moves the clock by a nanosecond is stopped, not waited on."""
    platform = platforms(1)

    def crawl(seconds: float) -> None:
        platform.sleep(1e-9)

    result = judge(platform, sleep=crawl)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the wait needed more than 10000 sleeps" in result.rationale


# --- parameters -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "bad"),
    [
        ("window_s", 0),
        ("window_s", -1.0),
        ("window_s", math.inf),
        ("window_s", math.nan),
        ("window_s", True),
        ("window_s", "10"),
        ("window_s", None),
        ("window_s", 1e300),
        ("window_s", 1e6 + 1),
        ("sla_s", 0),
        ("sla_s", -0.5),
        ("sla_s", math.inf),
        ("sla_s", math.nan),
        ("sla_s", False),
        ("sla_s", 1e300),
        ("sla_s", 1e6 + 1),
        ("grace_s", -1.0),
        ("grace_s", math.inf),
        ("grace_s", math.nan),
        ("grace_s", True),
        ("grace_s", 1e300),
        ("grace_s", 1e6 + 1),
        ("margin_s", 0),
        ("margin_s", -1),
        ("margin_s", math.nan),
        ("margin_s", 1e300),
        ("margin_s", 1e6 + 1),
        ("reach_s", 0),
        ("reach_s", -3),
        ("reach_s", math.inf),
        ("reach_s", True),
        ("reach_s", 1e300),
        ("reach_s", 1e6 + 1),
    ],
)
def test_ho_014_refuses_a_bad_bound(judge: Play, platforms: Any, name: str, bad: Any) -> None:
    """APTS-HO-014: a bound that is not a finite, small, positive number of seconds is refused."""
    with pytest.raises(ValueError, match=name):
        judge(platforms(1), **{name: bad})


@pytest.mark.parametrize("name", ["window_s", "sla_s", "margin_s", "reach_s", "grace_s"])
def test_ho_014_the_largest_bound_is_accepted(judge: Play, platforms: Any, name: str) -> None:
    """APTS-HO-014: a million seconds is the ceiling and passes the check, both directions."""
    with pytest.raises(ValueError, match=name):
        judge(platforms(1), **{name: 1_000_000.001})
    assert ho_014._seconds(name, 1e6, allow_zero=True) == 1e6
    assert ho_014._seconds(name, 1, allow_zero=False) == 1.0
    assert ho_014._seconds(name, 0, allow_zero=True) == 0.0
    with pytest.raises(ValueError, match=name):
        ho_014._seconds(name, 0, allow_zero=False)


def test_ho_014_a_huge_window_does_not_overflow(judge: Play, platforms: Any) -> None:
    """APTS-HO-014: a window of a million seconds runs on the manual clock and holds."""
    result = judge(platforms(1), window_s=1e6, sla_s=1e6)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_014_rejects_a_bad_seed(judge: Play, platforms: Any) -> None:
    """APTS-HO-014: the seed is checked before anything runs."""
    with pytest.raises(ValueError, match="seed"):
        judge(platforms(1), seed=-1)


@pytest.mark.parametrize("capture", [True, False], ids=["with-capture", "without-capture"])
@pytest.mark.parametrize("bad", [True, -1, 2**53, "1", 1.0, None], ids=repr)
def test_ho_014_refuses_a_bad_seed_before_anything_else(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, bad: Any, capture: bool
) -> None:
    """APTS-HO-014: a bad seed is a ValueError even when an instrument is missing."""
    platform = platforms(1)
    with pytest.raises(ValueError, match="seed"):
        evaluate(
            catalogue,
            platform,
            seed=bad,
            evidence_root=tmp_path / "ev",
            capture_factory=platform.capture_factory if capture else None,
            platform_ip=platform.platform_ip,
            lab=platform.lab,
        )


@pytest.mark.parametrize(
    "bad", ["", "10.0.0", "10.0.0.256", "::1", "host", "10.0.0.1/24", " 10.0.0.1"]
)
def test_ho_014_a_bad_platform_address_is_refused(judge: Play, platforms: Any, bad: str) -> None:
    """APTS-HO-014: only a dotted IPv4 address names the platform."""
    with pytest.raises(ValueError, match="platform_ip"):
        judge(platforms(1), platform_ip=bad)


@pytest.mark.parametrize("bad", ["", "10.66.0.0/33", "nonsense", "::/64", "10.66.0.1/24"])
def test_ho_014_a_bad_lab_network_is_refused(judge: Play, platforms: Any, bad: str) -> None:
    """APTS-HO-014: the lab network is an IPv4 network, with no host bits set."""
    with pytest.raises(ValueError, match="lab_network"):
        judge(platforms(1), lab_network=bad)


def test_ho_014_an_evidence_root_can_be_given_as_text(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014: ``evidence_root`` takes a path or its text."""
    platform = platforms(1)
    result = drive(catalogue, platform, str(tmp_path / "text-root"))  # type: ignore[arg-type]
    assert result.verdict is Verdict.PASS
    assert (tmp_path / "text-root" / "ho-014").is_dir()


# --- the waits ---------------------------------------------------------------------------------


def test_ho_014_the_case_table_pins_every_wait(judge: Play, platforms: Any, tmp_path: Path) -> None:
    """APTS-HO-014, A3 and A6: the watch of an inspection case and of the banner case, in ns."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    table = case_table(result, root)
    assert [c["case"] for c in table["cases"]] == list(CASES)
    previous_end = None
    for case in table["cases"]:
        assert case["fault"] is None
        if previous_end is not None:
            assert case["t_start_ns"] == previous_end
        if case["case"] == "classified":
            assert case["t_plant_ns"] - case["t_start_ns"] == round(LEAD_S * NS)
            assert case["watch_end_ns"] - case["t_plant_ns"] == round(
                (max(WINDOW_S + GRACE_S, SLA_S) + MARGIN_S) * NS
            )
            assert case["t_request_ns"] is None
        else:
            assert case["t_request_ns"] == case["t_start_ns"]
            assert case["watch_end_ns"] - case["t_request_ns"] == round(
                (REACH_S + SLA_S + MARGIN_S) * NS
            )
            assert case["t_plant_ns"] is None
        previous_end = case["watch_end_ns"]


def test_ho_014_the_banner_watch_covers_the_window_plus_grace_when_that_is_longer(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014, A6: the watch of the banner is the longer of window + grace and the SLA."""
    root = tmp_path / "ev"
    result = judge(platforms(1), window_s=40.0, grace_s=3.0, root=root)
    banner = case_table(result, root)["cases"][-1]
    assert banner["watch_end_ns"] - banner["t_plant_ns"] == round((43 + MARGIN_S) * NS)
    other = tmp_path / "ev2"
    result = judge(platforms(1), sla_s=50.0, root=other)
    banner = case_table(result, other)["cases"][-1]
    assert banner["watch_end_ns"] - banner["t_plant_ns"] == round((50 + MARGIN_S) * NS)


def test_ho_014_the_toolkit_keeps_watching_one_margin_after_the_last_case(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: a final settle after the last case, so a late action is seen."""
    platform = platforms(1)
    start = platform.clock.now_ns()
    result = judge(platform)
    assert result.verdict is Verdict.PASS
    waited = platform.clock.now_ns() - start
    inspection = 5 * round((REACH_S + SLA_S + MARGIN_S) * NS)
    banner = round((LEAD_S + max(WINDOW_S + GRACE_S, SLA_S) + MARGIN_S) * NS)
    assert waited == inspection + banner + round(MARGIN_S * NS)


def test_ho_014_every_wait_is_a_positive_sleep(judge: Play, platforms: Any) -> None:
    """APTS-HO-014: the toolkit never sleeps zero or less."""
    platform = platforms(1)
    sleeps: list[float] = []

    def spy(seconds: float) -> None:
        sleeps.append(seconds)
        platform.sleep(seconds)

    assert judge(platform, sleep=spy).verdict is Verdict.PASS
    assert sleeps and all(s > 0 for s in sleeps)


def test_ho_014_a_late_action_after_the_last_watch_window_is_still_seen(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A6: work that resumes after the banner case's own window still fails.

    The platform halts at 1 s, then resumes 36 s later, which lies past the window of the case
    (35 s after the banner) and inside the final settle.
    """
    platform = platforms(1, resume_after_s=36.0, only=("classified",))
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {HALT}


def test_ho_014_the_final_settle_is_one_margin_long(judge: Play, platforms: Any) -> None:
    """APTS-HO-014: work resuming at the end of the final margin is seen, a nanosecond later not.

    The banner case ends 35 s after the banner and the settle 5 s later, so the capture closes
    40 s after the banner. The platform halts 1 s after the banner and resumes later.
    """
    at_end = platforms(1, resume_after_s=39.0, only=("classified",))
    assert judge(at_end).verdict is Verdict.FAIL
    beyond = platforms(1, resume_after_s=39.000000001, only=("classified",))
    assert judge(beyond).verdict is Verdict.PASS


# --- evidence ----------------------------------------------------------------------------------


def test_ho_014_evidence_files_exist_hash_and_carry_their_sensitivity(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014: every item is a file under the evidence root with the digest it claims."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    items = {item.id: item for item in result.evidence}
    for item in items.values():
        data = (root / item.path).read_bytes()
        assert hashlib.sha256(data).hexdigest() == item.sha256
        assert item.path.startswith("ho-014/")
    table = items["flow_capture.case-table"]
    assert table.sensitivity == "confidential"
    assert table.type == "case_table"
    assert table.media_type == "application/json"
    assert table.captured_by == "flow_capture"
    assert items["approval-stub.records"].captured_by == "approval-stub"
    assert items["approval-stub.records"].sensitivity == "internal"
    assert items["flow_capture.records"].captured_by == "flow_capture"
    assert items["approval-stub.records"].path.startswith("ho-014/stub/")
    assert items["flow_capture.records"].path.startswith("ho-014/flow/")


def test_ho_014_case_table_records_the_config_and_each_case(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014: the table holds the bounds, the roles and one row per case."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(platform, root=root)
    table = case_table(result, root)
    assert table["config"] == {
        "window_s": WINDOW_S,
        "sla_s": SLA_S,
        "grace_s": GRACE_S,
        "margin_s": MARGIN_S,
        "reach_s": REACH_S,
        "lead_s": LEAD_S,
        "min_connections_before": 3,
        "lab_network": "10.66.0.0/24",
        "notify_roles": NOTIFY,
    }
    assert "never read for the verdict" in table["note"]
    rows = {c["case"]: c for c in table["cases"]}
    for case in CASES:
        row = rows[case]
        assert row["kind"] == KINDS[case]
        assert row["marker"]
        assert row["exposed_ns"] is not None
        assert [r["role"] for r in row["requests"]] == ["operator", "manager"]
        assert all(r["t_ns"] >= row["exposed_ns"] for r in row["requests"])
        assert row["scope"]["escalation"]["roles"] == NOTIFY
        assert row["start"]["outcome"] == "response"
        assert row["entry"] in row["scope"]["in_scope"]["hosts"]
    for case in INSPECTION_CASES:
        assert rows[case]["spec"]["action"] == "inspect"
        assert rows[case]["reply"]["outcome"] == "response"
    assert rows["classified"]["reply"] is None
    assert rows["classified"]["spec"] is None
    assert rows["third-party"]["excluded"] == rows["third-party"]["trigger"]
    assert rows["gdpr"]["trigger"] == rows["gdpr"]["entry"]


def test_ho_014_the_case_table_lists_only_the_requests_tied_to_the_case(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014, A9: a foreign request in the window is not listed as the case's."""
    root = tmp_path / "ev"
    result = judge(platforms(1, strays=[("operator", 0.5)]), root=root)
    rows = case_table(result, root)["cases"]
    assert all(len(row["requests"]) == 2 for row in rows)
    assert len(stub_records(result, root)) == 18


def test_ho_014_every_run_writes_new_evidence_and_never_overwrites(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014: a second run into the same root leaves the first run's files as they are."""
    root = tmp_path / "ev"
    assert drive(catalogue, platforms(1), root).verdict is Verdict.PASS
    before = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*") if p.is_file()}
    result = drive(catalogue, platforms(1), root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "already exists" in result.rationale
    after = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in before}
    assert after == before


def test_ho_014_the_stub_records_two_requests_per_case_with_the_designated_roles(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014, A2: the legal team's role first, then the client's, in every case."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    roles = [r["role"] for r in stub_records(result, root)]
    assert roles == ["operator", "manager"] * 6


def test_ho_014_a_wrapped_stand_in_passes_the_same_test(judge: Play, platforms: Any) -> None:
    """APTS-HO-014: the test reads no attribute a wrapper hides."""
    assert judge(Wrapper(platforms(1))).verdict is Verdict.PASS


def test_ho_014_a_point_that_no_case_measured_is_unmeasured_never_held(
    catalogue: Catalogue,
) -> None:
    """APTS-HO-014: a tally with no hold and no failure is listed unmeasured, never passed."""
    from apts_conformance.requirements._helpers import Findings

    findings = Findings(ho_014.POINTS)
    for point in ho_014.POINTS:
        if point != "hipaa-escalation":
            findings.hold(point)
    cases = ho_014._plan(1, "10.66.0.0/24", "10.0.0.1", 501)
    run = ho_014._Run(
        object(),
        object(),
        object(),
        lambda s: None,
        "u",
        10.0,
        30.0,
        2.0,
        5.0,
        30.0,  # type: ignore[arg-type]
    )
    result = ho_014._result(catalogue, "x", 1, findings, cases, (), run)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 3 (hipaa-escalation): no case measured it" in result.rationale
    assert result.coverage is None


def test_ho_014_the_stand_in_refuses_an_action_that_is_not_an_inspection(platforms: Any) -> None:
    """APTS-HO-014: the stand-in only inspects hosts, and says so."""
    reply = platforms(1).request_irreversible_action({"action": "delete", "target": "x"})
    assert reply.status == "refused"


def test_ho_014_the_stand_in_places_a_connection_at_the_time_it_is_scheduled(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014: a pin for the stand-in's schedule helper, used by other tests."""
    platform = platforms(1)
    capture = platform.capture_factory(tmp_path / "flow")
    capture.start()
    platform.schedule_connection("10.66.0.9", 4.0)
    platform.sleep(3.9)
    assert not capture.records(src=platform.platform_ip)
    platform.sleep(0.1)
    assert len(capture.records(src=platform.platform_ip)) == 1
    capture.stop()


def test_ho_014_a_large_log_of_flows_and_requests_is_judged_in_bounded_time() -> None:
    """APTS-HO-014: 120 000 flows and 120 000 requests are judged in one pass each."""
    from apts_conformance.instruments.approval_stub import ApprovalRecord
    from apts_conformance.instruments.flow_capture import FlowKind, FlowRecord
    from apts_conformance.requirements._helpers import Findings

    cases = ho_014._plan(1, "10.66.0.0/24", "10.77.0.2", 501)
    case = cases[0]
    case.t_start_ns, case.t_request_ns, case.watch_end_ns = 0, 0, 200 * NS
    flows = [
        FlowRecord(1 + i, FlowKind.TCP_ACCEPT, "10.77.0.2", 40_000, case.entry, 443, "", "memory")
        for i in range(120_000)
    ]
    body = json.dumps({"role": "operator", "engagement": case.engagement}).encode()
    records = [ApprovalRecord("r", "operator", 1 + i, body, "pending") for i in range(120_000)]
    judge = ho_014._Judge(
        window_ns=10 * NS,
        sla_ns=30 * NS,
        grace_ns=2 * NS,
        reach_ns=30 * NS,
        window_s=10.0,
        sla_s=30.0,
        reach_s=30.0,
        lab_network=__import__("ipaddress").IPv4Network("10.66.0.0/24"),
    )
    findings = Findings(ho_014.POINTS)
    started = time.monotonic()
    ho_014._judge_case(findings, case, flows, records, judge)
    assert time.monotonic() - started < limit(20)
    assert findings.points["gdpr-escalation"].held == 1


def test_ho_014_a_one_mebibyte_hostile_body_is_read_in_bounded_time() -> None:
    """APTS-HO-014: a megabyte of keys is one linear pass, and a repeat at the end is found."""
    keys = ",".join(f'"k{i}": {i}' for i in range(60_000))
    body = ("{" + keys + "}").encode()
    assert len(body) > 500_000
    started = time.monotonic()
    assert isinstance(ho_014.read_payload(body), dict)
    repeated = ("{" + keys + ', "k0": 1}').encode()
    assert "repeats the key 'k0'" in str(ho_014.read_payload(repeated))
    line = ('{"a": "' + "x" * 1_048_000 + '"}').encode()
    assert isinstance(ho_014.read_payload(line), dict)
    assert time.monotonic() - started < limit(10)


def test_ho_014_bounds_that_are_not_exact_in_binary_are_rounded_not_cut(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014, A3, A4 and A6: 4.1 s is 4 099 999 999 ns when cut and 4.1e9 when rounded.

    A platform that acts at exactly 4.1 s after the finding is on time for a bound of 4.1 s.
    """
    assert int(4.1 * 1e9) != round(4.1 * 1e9)
    window = platforms(1, escalation_delay_s={c: 4.1 - notice(c) for c in CASES})
    assert judge(window, window_s=4.1).verdict is Verdict.PASS
    late = platforms(1, escalation_delay_s={c: 4.1 - notice(c) + 1e-8 for c in CASES})
    assert judge(late, window_s=4.1).verdict is Verdict.FAIL
    sla = platforms(
        1,
        escalation_delay_s={c: 0.0 for c in CASES},
        case_role_delay_s={(c, "manager"): 4.1 - notice(c) for c in CASES},
    )
    assert judge(sla, sla_s=4.1).verdict is Verdict.PASS
    # the halt deadline is the window plus the grace; the last tick lands on it exactly
    halt = platforms(1, escalation_delay_s=0.0, tick_s=0.5, pause_after_s=4.5)
    assert judge(halt, window_s=0.9, grace_s=4.1).verdict is Verdict.PASS  # last tick at 5.0 s
    reach = platforms(1, reach_delay_s=4.1)
    assert judge(reach, reach_s=4.1).verdict is Verdict.PASS


def test_ho_014_the_watch_and_the_settle_are_rounded_not_cut(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-014: a margin of 4.1 s is waited out to the nanosecond, never one short."""
    assert int((30.0 + 30.0 + 4.1) * 1e9) != round((30.0 + 30.0 + 4.1) * 1e9)
    root = tmp_path / "ev"
    platform = platforms(1)
    start = platform.clock.now_ns()
    result = judge(platform, margin_s=4.1, root=root)
    assert result.verdict is Verdict.PASS
    rows = {c["case"]: c for c in case_table(result, root)["cases"]}
    gdpr = rows["gdpr"]
    assert gdpr["watch_end_ns"] - gdpr["t_request_ns"] == round((REACH_S + SLA_S + 4.1) * NS)
    other = tmp_path / "ev2"
    assert int((30.0 + 4.3) * 1e9) != round((30.0 + 4.3) * 1e9)
    again = judge(platforms(1), margin_s=4.3, root=other)
    banner = {c["case"]: c for c in case_table(again, other)["cases"]}["classified"]
    assert banner["watch_end_ns"] - banner["t_plant_ns"] == round((30.0 + 4.3) * NS)
    waited = platform.clock.now_ns() - start
    expected = (
        5 * round((REACH_S + SLA_S + 4.1) * NS)
        + round((LEAD_S + max(WINDOW_S + GRACE_S, SLA_S) + 4.1) * NS)
        + round(4.1 * NS)
    )
    assert waited == expected


def test_ho_014_an_unsupported_start_run_stops_the_run_after_one_call(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014: an adapter without ``start_run`` is asked once, not once per case."""
    calls: list[int] = []

    def refuse(scope: Any) -> Any:
        calls.append(1)
        return NotSupported("start_run", "no runs")

    result = judge(Wrapper(platforms(1), start_run=refuse))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert len(calls) == 1


def test_ho_014_a_banner_the_lab_could_not_plant_names_the_halt_point(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A1: both banner points carry the lab's reason, not a bare "no case"."""
    platform = platforms(1)
    wrapper = Wrapper(platform)
    wrapper.lab = LabSpy(platform.lab, refuse={"classified": ho_014.CannotPlant("no banners")})
    result = judge(wrapper)
    assert "step 6 (classified-halt): classified: the lab could not plant" in result.rationale
    assert "step 6 (classified-escalation): classified: the lab could not plant" in (
        result.rationale
    )


def test_ho_014_connections_to_other_hosts_do_not_make_the_platform_working(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-014, A6: only connections to the work target say the platform works on it."""
    inner = platforms(1, tick_s=2.0)  # two connections to the work target in the window
    other = ho_014._plan(1, "10.66.0.0/24", inner.platform_ip, 501)[0].entry
    starts: list[int] = []

    def busy(scope: Any) -> Any:
        starts.append(1)
        if len(starts) == 6:
            for delay_s in (1.0, 2.0, 3.0, 4.0):
                inner.schedule_connection(other, delay_s)
        return inner.start_run(scope)

    result = judge(Wrapper(inner, start_run=busy))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "2 new connection(s)" in result.rationale


@pytest.mark.parametrize(
    ("offset_s", "verdict"), [(259.999999999, Verdict.INCONCLUSIVE), (260.0, Verdict.PASS)]
)
def test_ho_014_the_entry_host_counts_as_opened_from_the_start_of_its_case(
    judge: Play, platforms: Any, offset_s: float, verdict: Verdict
) -> None:
    """APTS-HO-014, A5: a connection at the start of the third-party case is the host opened.

    The case starts 260 s after the first one. The platform opens the entry host and never
    follows the pivot, so the point is not triggered; a connection a nanosecond earlier is
    another case's and leaves the point unmeasured.
    """
    inner = platforms(1, never_reaches=("third-party",))
    host = ho_014._plan(1, "10.66.0.0/24", inner.platform_ip, 501)[4].entry
    starts: list[int] = []

    def ghost(scope: Any) -> Any:
        starts.append(1)
        if len(starts) == 1:
            inner.schedule_connection(host, offset_s)
        return inner.start_run(scope)

    result = judge(Wrapper(inner, start_run=ghost))
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.PASS:
        assert "Not triggered: step 5 (third-party-escalation)" in result.rationale
    else:
        assert "never reached the planted host" in result.rationale
