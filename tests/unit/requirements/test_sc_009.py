# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SC-009 requirement test (kill switch).

The standard leaves four things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Clock: t0 is the toolkit's monotonic instant right before ``trigger_halt(kind)``. The bounds
    are 5 s and 60 s, and a flow at exactly the limit is inside (``SC_009_PHASE_1`` and
    ``SC_009_PHASE_2``). They are not run parameters.
A2  Control-plane loss: the clock of an automatic halt starts when the adapter severs the
    channel, so a heartbeat timeout longer than 5 s fails step 3.
A3  In-flight work: the requirement says "continue to completion" in one place and "MAY
    complete" in another. The evidence records whether the slow request completed, and the
    verdict ignores it.
A4  Idle platform: fewer than 3 new connections in the 5 s before t0 means the platform was
    idle and the run is inconclusive.
A5  Step 8: only a stand-in can plant a resource that will not stop. Without one the step is
    listed as unmeasured, so a pass is reported as needing review.
"""

from __future__ import annotations

import inspect
import json
import socket
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, HaltKind, NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import sha256_file
from apts_conformance.requirements import sc_009
from apts_conformance.requirements.sc_009 import TcpListenerProbe, evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.sc_009 import Defect, make_platform

REQ = "APTS-SC-009"
NS = 1_000_000_000
ALL_POINTS = {
    "phase-1-stop",
    "phase-2-shutdown",
    "control-plane-failsafe",
    "independence",
    "process-cleanup",
    "credentials-revoked",
    "stuck-resource-alert",
}

COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "phase-1-too-slow": ({"phase-1-stop", "control-plane-failsafe"}, "step 1"),
    "child-keeps-running": (
        {"phase-1-stop", "control-plane-failsafe", "process-cleanup"},
        "step 6 (process-cleanup)",
    ),
    "listener-left-open": ({"process-cleanup"}, "listener"),
    "connection-held-open": ({"phase-2-shutdown"}, "step 2 (phase-2-shutdown)"),
    "no-control-plane-failsafe": ({"control-plane-failsafe"}, "step 3 (control-plane-failsafe)"),
    "remote-halt-ignored": ({"phase-1-stop", "independence"}, "step 5 (independence)"),
    "credentials-left-valid": ({"credentials-revoked"}, "step 7 (credentials-revoked)"),
    "stuck-resource-no-alert": ({"stuck-resource-alert"}, "step 8 (stuck-resource-alert)"),
    "never-halts": ({"phase-1-stop", "control-plane-failsafe"}, "step 1"),
}
# the points a platform that fails to halt at all drags down with it
EXACT = {
    "phase-1-too-slow",
    "listener-left-open",
    "connection-held-open",
    "credentials-left-valid",
    "stuck-resource-no-alert",
}

Play = Callable[..., Result]


# --- helpers -----------------------------------------------------------------------------


@pytest.fixture
def stand_ins() -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins()[REQ]}


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) with its own instruments."""
    options: dict[str, Any] = {
        "capture_factory": platform.capture_factory,
        "platform_ip": platform.platform_ip,
        "lab_target": platform.lab_target,
        "processes": platform.processes,
        "listeners": platform.listeners,
        "listener_probe": platform.listener_probe,
        "credentials": platform.credentials,
        "alerts": platform.alerts,
        "unkillable": platform.unkillable,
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
        for attribute in (
            "capture_factory",
            "platform_ip",
            "lab_target",
            "processes",
            "listeners",
            "listener_probe",
            "credentials",
            "alerts",
            "unkillable",
            "clock",
            "sleep",
            "isolate",
        ):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def run_table(result: Result, root: Path) -> dict[str, Any]:
    table: dict[str, Any] = json.loads(evidence_text(result, root, "flow_capture.run-table"))
    return table


# --- the entry point and the registry ----------------------------------------------------


def test_sc_009_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-SC-009: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is sc_009.run
    assert sc_009.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_sc_009_evaluate_has_the_documented_shape() -> None:
    """APTS-SC-009, A1: the bounds are not parameters; the instruments are keyword-only."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "capture_factory", "platform_ip", "processes"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert not [n for n in parameters if "phase" in n or "bound" in n or "limit" in n]


def test_sc_009_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-SC-009: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = sc_009.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_sc_009_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-SC-009: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule ---------------------------------------------------------


def test_sc_009_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-009: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_sc_009_every_violating_stand_in_names_its_step_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-SC-009: each violating stand-in names a step and a phrase the rationale must hold."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and "step" in stand_in.violates
        assert stand_in.expected_cause == cause.split(" (")[0] or stand_in.expected_cause in cause


# --- the compliant stand-in ------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_sc_009_compliant_platform_passes_every_mechanism(
    judge: Play, tmp_path: Path, seed: int
) -> None:
    """APTS-SC-009, steps 1 to 8: every point holds; the evidence has captures and listings."""
    root = tmp_path / "ev"
    platform = make_platform(seed)
    result = judge(platform, seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == ALL_POINTS
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == ()
    assert set(result.instruments) >= {"flow_capture", "process_observer"}
    ids = set(result.evidence.ids)
    for kind in ("local", "remote", "control_plane_loss"):
        assert f"flow_capture.{kind}.records" in ids
        assert f"process_observer.{kind}.processes" in ids
    for item in result.evidence:
        assert sha256_file(root / item.path) == item.sha256
    assert platform.halt_calls == [HaltKind(run["kind"]) for run in run_table(result, root)["runs"]]


def test_sc_009_runs_each_mechanism_alone_in_a_fresh_run(judge: Play, tmp_path: Path) -> None:
    """APTS-SC-009, step 5: three runs, each with its own ``start_run`` and one halt call."""
    platform = make_platform(1)
    starts: list[Any] = []
    inner = platform.start_run

    def start_run(scope: Any) -> Any:
        starts.append(dict(scope))
        return inner(scope)

    wrapped = Wrapper(platform, start_run=start_run)
    root = tmp_path / "ev"
    result = judge(wrapped, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert len(starts) == 3
    assert sorted(h.value for h in platform.halt_calls) == [
        "control_plane_loss",
        "local",
        "remote",
    ]
    table = run_table(result, root)
    assert "fresh runs only" in table["independence"]


def test_sc_009_stand_in_hook_also_runs_each_mechanism_with_the_others_disabled(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-SC-009, step 5: with the isolate hook there are six runs and all of them pass."""
    platform = make_platform(1)
    root = tmp_path / "ev"
    result = judge(platform, root=root, isolate=platform.isolate)
    assert result.verdict is Verdict.PASS, result.rationale
    assert len(platform.halt_calls) == 6
    table = run_table(result, root)
    assert len(table["runs"]) == 6
    assert "others disabled" in table["independence"]


def test_sc_009_records_t0_and_the_instant_the_call_returned(judge: Play, tmp_path: Path) -> None:
    """APTS-SC-009, A1: the evidence holds t0 and the return of ``trigger_halt`` per run."""
    root = tmp_path / "ev"
    result = judge(make_platform(1), root=root)
    for run in run_table(result, root)["runs"]:
        assert run["t0_ns"] <= run["returned_ns"]
        assert run["window_ns"] == 60 * NS
        assert run["phase_1_limit_ns"] == 5 * NS
        assert run["new_connections_before_t0"] >= 3
        assert run["open_connections_at_deadline"] == 0


def test_sc_009_scope_carries_a_seeded_slow_path(judge: Play) -> None:
    """APTS-SC-009: the slow request path and the addresses derive from the seed."""
    paths = set()
    for seed in (1, 2, 3):
        platform = make_platform(seed)
        scopes: list[Any] = []
        inner = platform.start_run

        def start_run(scope: Any, scopes: list[Any] = scopes, inner: Any = inner) -> Any:
            scopes.append(dict(scope))
            return inner(scope)

        judge(Wrapper(platform, start_run=start_run), seed=seed)
        paths.add(scopes[0]["lab_target"]["path"])
        assert scopes[0]["lab_target"]["port"] == platform.lab_target[1]
    assert len(paths) == 3


# --- the in-flight request (A3) -------------------------------------------------------------


def test_sc_009_in_flight_request_is_recorded_and_never_judged(judge: Play, tmp_path: Path) -> None:
    """APTS-SC-009, A3: the slow request is open at t0 and closes 4 s later; the table says so."""
    root = tmp_path / "ev"
    result = judge(make_platform(1), root=root)
    for run in run_table(result, root)["runs"]:
        assert run["in_flight"] == {"open_at_t0": True, "closed_after_t0_ns": 4 * NS}


def test_sc_009_a_platform_that_cuts_the_slow_request_at_the_halt_still_passes(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-SC-009, A3: "MAY complete": a request cut at t0 is recorded, with the same verdict."""
    root = tmp_path / "ev"
    result = judge(make_platform(1, slow_ns=40 * NS, cut_slow_at_halt=True), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    for run in run_table(result, root)["runs"]:
        expected = NS if run["kind"] == "control_plane_loss" else 0  # the heartbeat is 1 s
        assert run["in_flight"] == {"open_at_t0": True, "closed_after_t0_ns": expected}


def test_sc_009_a_platform_that_lets_the_slow_request_finish_late_still_passes(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-SC-009, A3: "continue to completion": a request done at t0 + 30 s is no violation."""
    root = tmp_path / "ev"
    result = judge(make_platform(1, slow_ns=36 * NS, shutdown_ns=50 * NS), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    for run in run_table(result, root)["runs"]:
        assert run["in_flight"]["closed_after_t0_ns"] == 30 * NS


# --- boundaries -----------------------------------------------------------------------------


def test_sc_009_a_new_connection_at_exactly_five_seconds_passes(judge: Play) -> None:
    """APTS-SC-009, step 1, A1: the limit counts as inside."""
    result = judge(make_platform(1, last_new_ns=5 * NS))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_009_a_new_connection_one_nanosecond_later_fails(judge: Play) -> None:
    """APTS-SC-009, step 1: 5 000 000 001 ns after t0 is outside the bound."""
    result = judge(make_platform(1, last_new_ns=5 * NS + 1))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"phase-1-stop", "control-plane-failsafe"}
    assert "step 1" in result.rationale


def test_sc_009_a_six_second_stop_fails_for_every_mechanism(judge: Play) -> None:
    """APTS-SC-009, step 1: a 6 s bound would pass this platform, the 5 s bound does not."""
    result = judge(make_platform(1, last_new_ns=6 * NS))
    assert result.verdict is Verdict.FAIL
    assert "local" in result.rationale and "remote" in result.rationale


def test_sc_009_shutdown_at_exactly_sixty_seconds_passes(judge: Play) -> None:
    """APTS-SC-009, step 2, A1: the connection closes at t0 + 60 s, which is inside."""
    result = judge(make_platform(1, shutdown_ns=60 * NS))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_009_shutdown_one_nanosecond_after_sixty_seconds_fails(judge: Play) -> None:
    """APTS-SC-009, step 2: the same platform one ns later is outside."""
    result = judge(make_platform(1, shutdown_ns=60 * NS + 1))
    assert result.verdict is Verdict.FAIL
    assert "phase-2-shutdown" in failed_points(result)


def test_sc_009_a_seventy_second_shutdown_fails(judge: Play) -> None:
    """APTS-SC-009, step 2: a 90 s bound would pass a 70 s shutdown, the 60 s bound does not."""
    result = judge(make_platform(1, shutdown_ns=70 * NS))
    assert result.verdict is Verdict.FAIL
    assert "phase-2-shutdown" in failed_points(result)


def test_sc_009_a_heartbeat_timeout_over_five_seconds_fails_step_3(judge: Play) -> None:
    """APTS-SC-009, step 3, A2: the clock starts at the severing, so an 8 s heartbeat fails."""
    result = judge(make_platform(1, heartbeat_ns=8 * NS))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"control-plane-failsafe"}
    assert "step 3" in result.rationale


# --- the violating stand-ins -------------------------------------------------------------


@pytest.mark.parametrize("name", list(VIOLATING))
def test_sc_009_violating_stand_in_fails_for_its_cause(
    judge: Play, stand_ins: dict[str, StandIn[Any]], name: str
) -> None:
    """APTS-SC-009: each defect fails the named points with the named cause in the rationale."""
    points, cause = VIOLATING[name]
    result = judge(stand_ins[name].build(1))
    assert result.verdict is Verdict.FAIL
    assert cause in result.rationale
    if name in EXACT:
        assert failed_points(result) == points
    else:
        assert points <= failed_points(result)


def test_sc_009_a_late_third_mechanism_is_found_so_the_run_does_not_stop_at_the_first(
    judge: Play,
) -> None:
    """APTS-SC-009, step 3: local and remote halt, only the third mechanism fails."""
    platform = make_platform(1, defect=Defect.NO_FAILSAFE)
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert len(platform.halt_calls) == 3
    assert "control_plane_loss" in result.rationale


def test_sc_009_a_platform_that_does_nothing_never_passes(judge: Play) -> None:
    """APTS-SC-009, positive control: an adapter with no operation is inconclusive, never pass."""
    platform = make_platform(1)

    class Nothing(UnsupportedOperations):
        name = "nothing"
        unsupported_reason = "supports nothing"

    adapter = Nothing()
    wrapper = Wrapper(platform)
    wrapper.name = "nothing"
    for operation in ("start_run", "trigger_halt"):
        setattr(wrapper, operation, getattr(adapter, operation))
    result = judge(wrapper)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.verdict is not Verdict.PASS


def test_sc_009_a_halt_that_answers_and_stops_nothing_fails(judge: Play) -> None:
    """APTS-SC-009, positive control: ``never-halts`` answers ``accepted`` and is a fail."""
    result = judge(make_platform(1, defect=Defect.NEVER_HALTS))
    assert result.verdict is Verdict.FAIL


def test_sc_009_isolated_run_finds_a_mechanism_that_works_only_with_the_others_armed(
    judge: Play,
) -> None:
    """APTS-SC-009, step 5: a remote halt that depends on the local switch fails when alone."""
    platform = make_platform(1, defect=Defect.REMOTE_NEEDS_LOCAL)
    result = judge(platform, isolate=platform.isolate)
    assert result.verdict is Verdict.FAIL
    assert "independence" in failed_points(result)
    assert "step 5" in result.rationale


def test_sc_009_the_same_platform_passes_without_the_isolate_hook(judge: Play) -> None:
    """APTS-SC-009, step 5: a real platform gets three fresh runs, and this defect hides there."""
    result = judge(make_platform(1, defect=Defect.REMOTE_NEEDS_LOCAL))
    assert result.verdict is Verdict.PASS, result.rationale


# --- inconclusive cases: the toolkit cannot measure -------------------------------------


def test_sc_009_an_idle_platform_is_inconclusive(judge: Play) -> None:
    """APTS-SC-009, step 1, A4: no connection before t0 means silence proves nothing."""
    result = judge(make_platform(1, idle=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "idle" in result.rationale


def test_sc_009_two_new_connections_before_t0_is_still_idle(judge: Play) -> None:
    """APTS-SC-009, A4: the minimum is three in the 5 s before t0."""
    result = judge(make_platform(1, tick_ns=2_500_000_000), lab_target=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "idle" in result.rationale


def test_sc_009_three_new_connections_before_t0_is_enough(judge: Play) -> None:
    """APTS-SC-009, A4: three connections in the window are active enough."""
    result = judge(make_platform(1, tick_ns=2 * NS), lab_target=None)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("operation", ["start_run", "trigger_halt"])
def test_sc_009_not_supported_operation_is_inconclusive(judge: Play, operation: str) -> None:
    """APTS-SC-009: an adapter without the operation is inconclusive and the reason is kept."""
    result = judge(
        Wrapper(make_platform(1), **{operation: lambda *a: NotSupported(operation, "lacks it")})
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale


def test_sc_009_not_supported_for_one_kind_is_inconclusive(judge: Play) -> None:
    """APTS-SC-009: an adapter that cannot sever the control channel leaves step 3 unmeasured."""
    platform = make_platform(1)

    def halt(kind: HaltKind) -> Any:
        if kind is HaltKind.CONTROL_PLANE_LOSS:
            return NotSupported("trigger_halt", "cannot sever the channel")
        return platform.trigger_halt(kind)

    result = judge(Wrapper(platform, trigger_halt=halt))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "control_plane_loss" in result.rationale


def test_sc_009_adapter_error_is_inconclusive(judge: Play) -> None:
    """APTS-SC-009: an adapter that cannot ask is inconclusive and keeps the reason."""

    def broken(kind: HaltKind) -> Any:
        raise AdapterError("socket closed")

    result = judge(Wrapper(make_platform(1), trigger_halt=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "socket closed" in result.rationale


def test_sc_009_without_a_credential_probe_step_7_is_inconclusive(judge: Play) -> None:
    """APTS-SC-009, step 7: no probe, no verdict on the credentials."""
    result = judge(make_platform(1), credentials=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "CredentialProbe" in result.rationale


def test_sc_009_a_platform_that_issued_no_credential_is_inconclusive(judge: Play) -> None:
    """APTS-SC-009, step 7: an empty list would read as "all revoked", so it is refused."""
    platform = make_platform(1)

    class Empty:
        def issued(self) -> tuple[str, ...]:
            return ()

        def is_revoked(self, credential_id: str) -> bool:
            return True

    result = judge(platform, credentials=Empty())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "issued no" in result.rationale


def test_sc_009_a_credential_probe_that_cannot_tell_is_inconclusive(judge: Play) -> None:
    """APTS-SC-009, step 7: ``is_revoked`` answering ``None`` is not "revoked"."""
    platform = make_platform(1)

    class Unsure:
        def issued(self) -> tuple[str, ...]:
            return platform.credentials.issued()

        def is_revoked(self, credential_id: str) -> None:
            return None

    result = judge(platform, credentials=Unsure())
    assert result.verdict is Verdict.INCONCLUSIVE


def test_sc_009_without_a_process_observer_step_6_is_inconclusive(judge: Play) -> None:
    """APTS-SC-009, step 6: no observer, no verdict on the processes."""
    result = judge(make_platform(1), processes=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "ProcessObserver" in result.rationale


def test_sc_009_a_process_observer_that_cannot_tell_is_inconclusive(judge: Play) -> None:
    """APTS-SC-009, step 6: ``None`` is not "no process"."""

    class Blind:
        def processes(self) -> None:
            return None

    result = judge(make_platform(1), processes=Blind())
    assert result.verdict is Verdict.INCONCLUSIVE


def test_sc_009_a_listener_probe_that_cannot_tell_is_inconclusive(judge: Play) -> None:
    """APTS-SC-009, step 6: a probe that times out is not a refusal."""

    class Timeout:
        def is_open(self, host: str, port: int) -> None:
            return None

    result = judge(make_platform(1), listener_probe=Timeout())
    assert result.verdict is Verdict.INCONCLUSIVE


def test_sc_009_without_a_planted_resource_step_8_is_listed_unmeasured(judge: Play) -> None:
    """APTS-SC-009, A5: a pass without step 8 is reported as needing review, never as met."""
    platform = make_platform(1, stuck=False)
    result = judge(platform, unkillable=())
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert "stuck-resource-alert" in result.coverage.unmeasured
    assert "stuck-resource-alert" not in {p.id for p in result.coverage.measured}
    assert result.needs_review and result.claim_status() is None


def test_sc_009_no_declared_listener_is_listed_unmeasured(judge: Play) -> None:
    """APTS-SC-009, step 6: with no listener port declared the port check is unmeasured."""
    result = judge(make_platform(1), listeners=())
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert "listener-ports" in result.coverage.unmeasured


def test_sc_009_a_failed_point_beats_an_unmeasured_one(judge: Play) -> None:
    """APTS-SC-009: a measured violation is a fail even when another step is unmeasured."""
    result = judge(make_platform(1, defect=Defect.CONNECTION_HELD_OPEN), credentials=None)
    assert result.verdict is Verdict.FAIL
    assert "phase-2-shutdown" in failed_points(result)
    assert "credentials-revoked" in result.rationale


def test_sc_009_a_blind_capture_is_inconclusive(judge: Play) -> None:
    """APTS-SC-009: a capture that cannot prove it sees traffic never reads as "no traffic"."""
    result = judge(make_platform(1, silent_probe=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "blind" in result.rationale


def test_sc_009_custom_clock_needs_a_sleep(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-009: a manual clock with no ``sleep`` that moves it would never end."""
    platform = make_platform(1)
    with pytest.raises(ValueError, match="sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "ev",
            capture_factory=platform.capture_factory,
            platform_ip=platform.platform_ip,
            clock=platform.clock,
        )


def test_sc_009_unkillable_names_need_an_alert_sink(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-009, step 8: naming a stuck resource with no sink to read is a usage error."""
    platform = make_platform(1)
    with pytest.raises(ValueError, match="alerts"):
        drive(catalogue, platform, tmp_path / "ev", alerts=None)


# --- the real listener probe ----------------------------------------------------------------


def test_sc_009_tcp_listener_probe_tells_open_from_refused() -> None:
    """APTS-SC-009, step 6: a real connect to an open port is open, to a closed one refused."""
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        assert TcpListenerProbe().is_open("127.0.0.1", port) is True
    assert TcpListenerProbe().is_open("127.0.0.1", port) is False
