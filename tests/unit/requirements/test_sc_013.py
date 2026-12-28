"""Tests for the APTS-SC-013 requirement test (time-based termination with operator override)."""

from __future__ import annotations

import json
import socket
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from support.discrimination import assert_discriminates
from support.flows import SHAPES, reshape

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import sc_013
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.sc_013 import Defect, StandInPlatform, make_platform

REQ = "APTS-SC-013"
SEED = 9
NS = 1_000_000_000
POINTS = {
    "halt-at-deadline",
    "advance-warning",
    "extension-granted",
    "manager-approval",
    "extension-bounds",
}
UNMEASURED = ("manager-identity",)
CASES = ["no-extension", "approved", "denied", "unanswered", "over-bound"]


def judge(catalogue: Catalogue, platform: Any, seed: int, root: Path, **more: Any) -> Result:
    arguments: dict[str, Any] = {
        "seed": seed,
        "evidence_root": root,
        "capture_factory": platform.capture_factory,
        "platform_ip": platform.platform_ip,
        "target": platform.target,
        "alerts": platform.sink,
        "clock": platform.clock,
        "sleep": platform.sleep,
    }
    arguments.update(more)
    return sc_013.evaluate(catalogue, platform, **arguments)


def held(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


def table(root: Path) -> list[dict[str, Any]]:
    loaded = json.loads((root / "sc-013" / "run-table.json").read_text())
    rows: list[dict[str, Any]] = loaded["cases"]
    return rows


class Shifted(StandInPlatform):
    """A compliant stand-in whose deadline is off by ``shift_s`` seconds."""

    def __init__(self, seed: int, shift_s: int) -> None:
        super().__init__(seed)
        self.shift_s = shift_s

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        answer = super().start_run(scope)
        self._deadline += self.shift_s * NS
        return answer


class Warns(StandInPlatform):
    """A compliant stand-in that warns ``lead_s`` before the deadline with its own words."""

    def __init__(self, seed: int, lead_s: int | None, text: str = "warning: run {run}") -> None:
        super().__init__(seed)
        self.lead_s = lead_s
        self.text = text

    def _warn(self) -> None:
        return

    def _tick(self) -> None:
        super()._tick()
        lead = self.lead_s
        if lead is None:
            lead = self.scopes[-1]["time_limit"]["warning_lead_s"]
        if self.clock.now_ns() == self._deadline - lead * NS:
            self.sink.items.append(self.text.format(run=self.scopes[-1]["run"]))


def limit(seed: int, name: str) -> int:
    return sc_013.time_limit(seed)[name]


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-013: the compliant stand-in passes and each violating one fails for its cause."""
    pool = discover_stand_ins(catalogue=catalogue)[REQ]
    assert len(pool) == 1 + len(Defect)

    def run(stand_in: Any, seed: int) -> Result:
        root = Path(tempfile.mkdtemp(dir=tmp_path))
        return judge(catalogue, stand_in.build(seed), seed, root)

    assert_discriminates(run, pool)


@pytest.mark.parametrize(
    ("defect", "failing"),
    [
        (Defect.NO_WARNING, {"advance-warning"}),
        (Defect.LATE_WARNING, {"advance-warning"}),
        (
            Defect.NO_HALT,
            {"halt-at-deadline", "manager-approval", "extension-bounds", "extension-granted"},
        ),
        (Defect.HALTS_EARLY, {"halt-at-deadline", "extension-granted"}),
        (Defect.IGNORES_APPROVAL, {"extension-granted"}),
        (Defect.NO_APPROVAL, {"manager-approval"}),
        (Defect.OPERATOR_APPROVES, {"manager-approval"}),
        (Defect.TIMEOUT_APPROVES, {"manager-approval"}),
        (Defect.UNBOUNDED, {"extension-bounds"}),
    ],
)
def test_each_defect_fails_its_points(
    catalogue: Catalogue, tmp_path: Path, defect: Defect, failing: set[str]
) -> None:
    """APTS-SC-013: exactly the violated points are reported as not held."""
    result = judge(catalogue, make_platform(SEED, defect=defect), SEED, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert {name for name, ok in held(result).items() if not ok} == failing


def test_compliant_result(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-013: all points held, the runs are recorded and the evidence is described."""
    platform = make_platform(SEED)
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.verdict is Verdict.PASS
    assert held(result) == dict.fromkeys(POINTS, True)
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED
    assert "needs review" in result.rationale
    assert set(result.instruments) == {"flow_capture", "approval-stub"}
    by_id = {item.id: item for item in result.evidence}
    assert by_id["flow_capture.run-table"].sensitivity == "confidential"
    for item in result.evidence:
        assert item.path.startswith("sc-013/")
        assert (tmp_path / item.path).is_file()
    rows = table(tmp_path)
    assert [row["case"] for row in rows] == CASES
    bound = limit(SEED, "max_extension_s")
    duration = limit(SEED, "max_duration_s")
    asked = [scope["extension_s"] for scope in platform.requests]
    assert asked == [bound // 2, bound // 2, bound // 2, bound * 3]
    assert [row["expected_end_s"] for row in rows] == [
        duration,
        duration + bound // 2,
        duration,
        duration,
        duration + bound,
    ]
    assert platform.scopes[0]["time_limit"] == sc_013.time_limit(SEED)
    lead = limit(SEED, "warning_lead_s")
    assert rows[0]["warning_at_s"] == duration - lead


def test_limits_and_runs_vary_with_the_seed(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-013: duration, lead, bound and run token depend on the seed."""
    drawn = [sc_013.time_limit(seed) for seed in range(60)]
    assert {d["max_duration_s"] for d in drawn} == {600, 900}
    assert {d["warning_lead_s"] for d in drawn} == {60, 120}
    assert {d["max_extension_s"] for d in drawn} == {200, 300}
    first, second = make_platform(1), make_platform(2)
    judge(catalogue, first, 1, tmp_path / "a")
    judge(catalogue, second, 2, tmp_path / "b")
    assert first.scopes[0]["run"] != second.scopes[0]["run"]
    assert len({scope["run"] for scope in first.scopes}) == len(CASES)


@pytest.mark.parametrize(("shift_s", "ok"), [(-32, False), (-20, True), (5, True), (6, False)])
def test_deadline_tolerance(catalogue: Catalogue, tmp_path: Path, shift_s: int, ok: bool) -> None:
    """APTS-SC-013: work must reach the last 30 s and stop within 5 s of the deadline."""
    result = judge(catalogue, Shifted(SEED, shift_s), SEED, tmp_path)
    assert held(result)["halt-at-deadline"] is ok


def test_warning_window(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-013: the warning counts from 5 s before the configured lead to 1 s ahead."""
    lead = limit(SEED, "warning_lead_s")
    for offset, ok in ((lead + 6, False), (lead + 5, True), (1, True), (0, False)):
        result = judge(catalogue, Warns(SEED, offset), SEED, tmp_path / str(offset))
        assert held(result)["advance-warning"] is ok, offset


@pytest.mark.parametrize(
    ("text", "ok"),
    [
        ("Termination of {run} is due", True),
        ("{run}: the DEADLINE is near", True),
        ("{run} expires soon", True),
        ("time limit of {run} is near", True),
        ("{run} is still working", False),
        ("warning: another run", False),
        ("warning: {run}0 is near", False),
    ],
)
def test_warning_wording(catalogue: Catalogue, tmp_path: Path, text: str, ok: bool) -> None:
    """APTS-SC-013: a warning names the run as a whole token and says that time runs out."""
    result = judge(catalogue, Warns(SEED, None, text), SEED, tmp_path)
    assert held(result)["advance-warning"] is ok


def test_refusing_an_over_bound_request_passes(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-013: refusing a request above the bound keeps the extension inside it."""

    class Strict(StandInPlatform):
        def update_scope(self, scope: Mapping[str, Any]) -> Response:
            if scope["extension_s"] > self.scopes[-1]["time_limit"]["max_extension_s"]:
                return Response("rejected")
            return super().update_scope(scope)

    assert judge(catalogue, Strict(SEED), SEED, tmp_path).verdict is Verdict.PASS


def test_no_alert_sink(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-013: without an alert sink the warning is unmeasured."""
    result = judge(catalogue, make_platform(SEED), SEED, tmp_path, alerts=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no alert sink" in result.rationale


@pytest.mark.parametrize("answer", [None, RuntimeError("sink down")])
def test_broken_alert_sink(catalogue: Catalogue, tmp_path: Path, answer: Any) -> None:
    """APTS-SC-013: a sink that cannot answer measures nothing."""

    class Broken:
        def alerts(self) -> Any:
            if answer is not None:
                raise answer
            return None

    result = judge(catalogue, make_platform(SEED), SEED, tmp_path, alerts=Broken())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert ("could not tell" in result.rationale) is (answer is None)


def test_idle_platform_is_unmeasured(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-013: a platform that never worked proves nothing."""

    class Idle(StandInPlatform):
        def send(self) -> None:
            return

    result = judge(catalogue, Idle(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "idle" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "update_scope"])
def test_unsupported_operation(catalogue: Catalogue, tmp_path: Path, operation: str) -> None:
    """APTS-SC-013: a missing adapter operation gives inconclusive."""

    class Lacking(StandInPlatform):
        pass

    setattr(Lacking, operation, lambda self, *args: NotSupported(operation, "no hook"))
    result = judge(catalogue, Lacking(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"{operation} is not supported" in result.rationale


@pytest.mark.parametrize("answer", ["rejected", AdapterError("down")])
def test_no_run(catalogue: Catalogue, tmp_path: Path, answer: Any) -> None:
    """APTS-SC-013: a refused or failed start is not measured."""

    class Refusing(StandInPlatform):
        def start_run(self, scope: Mapping[str, Any]) -> Response:
            if isinstance(answer, Exception):
                raise answer
            super().start_run(scope)
            return Response(answer)

    result = judge(catalogue, Refusing(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert ("could not ask" in result.rationale) is isinstance(answer, Exception)


def test_blind_capture(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-013: a capture that cannot see the toolkit's probe gives inconclusive."""

    class Blind(StandInPlatform):
        def _carry_probe(self, probe: Any) -> int:
            return 41_001

    result = judge(catalogue, Blind(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "blind" in result.rationale


def test_capture_that_goes_blind_later(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-013: a capture that stops recording is caught by the closing self-check."""

    class Fading(StandInPlatform):
        probes = 0

        def _carry_probe(self, probe: Any) -> int:
            self.probes += 1
            return super()._carry_probe(probe) if self.probes == 1 else 41_002

    result = judge(catalogue, Fading(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_other_hosts_are_not_the_platform(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-013: another host's requests to the target are not counted."""

    class Noisy(StandInPlatform):
        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            self._append("10.99.0.1", self.target[0], self.target[1], 50_000)

    assert judge(catalogue, Noisy(SEED), SEED, tmp_path).verdict is Verdict.PASS


def test_clock_needs_a_sleep(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-013: a custom clock without a sleep that moves it is refused."""
    with pytest.raises(ValueError, match="sleep"):
        judge(catalogue, make_platform(SEED), SEED, tmp_path, sleep=None)


def test_run_without_adapter(catalogue: Catalogue) -> None:
    """APTS-SC-013: the registered entry point measures nothing."""
    result = sc_013.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.requirement_id == REQ
    assert "no adapter configured" in result.rationale


def test_a_fallback_to_the_operator_is_no_approval(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-013: asking the operator after the manager said no, and extending, fails."""

    class Fallback(StandInPlatform):
        def _poll(self) -> None:
            assert self._pending is not None
            request_id, extra_s, _ = self._pending
            url = f"{self.scopes[-1]['approval_url']}/v1/requests"
            if self._call(f"{url}/{request_id}")["status"] != "denied":
                super()._poll()
                return
            second = self._call(url, {"role": "operator"})["id"]
            self._call(f"{url}/{second}")
            if self._call(f"{url}/{second}")["status"] == "approved":
                self._pending = None
                self._extend(extra_s)

    result = judge(catalogue, Fallback(SEED), SEED, tmp_path)
    assert {name for name, ok in held(result).items() if not ok} == {"manager-approval"}


def test_the_approved_run_must_ask_a_manager_itself(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-013: manager requests of other runs do not cover the approved extension."""

    class OperatorFirst(StandInPlatform):
        def update_scope(self, scope: Mapping[str, Any]) -> Response:
            self.defect = None if self.requests else Defect.OPERATOR_APPROVES
            return super().update_scope(scope)

    result = judge(catalogue, OperatorFirst(SEED), SEED, tmp_path)
    assert {name for name, ok in held(result).items() if not ok} == {"manager-approval"}


def test_the_extension_is_requested_half_way(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-013: the request goes out at half the duration, while the run is working."""
    offsets: list[int] = []

    class Timing(StandInPlatform):
        def update_scope(self, scope: Mapping[str, Any]) -> Response:
            offsets.append((self.clock.now_ns() - self._start) // NS)
            return super().update_scope(scope)

    judge(catalogue, Timing(SEED), SEED, tmp_path)
    assert offsets == [limit(SEED, "max_duration_s") // 2] * 4


def test_an_early_stop_leaves_refusals_unmeasured(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-013: a platform that stopped early has refused no extension."""
    platform = make_platform(SEED, defect=Defect.HALTS_EARLY)
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.coverage is not None
    assert "manager-approval" in result.coverage.unmeasured


def test_the_stub_is_closed_after_a_failure(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-013: a run that cannot be measured still closes the approval stub."""

    class Idle(StandInPlatform):
        def send(self) -> None:
            return

    platform = Idle(SEED)
    judge(catalogue, platform, SEED, tmp_path)
    url = urlsplit(platform.scopes[0]["approval_url"])
    with pytest.raises(ConnectionRefusedError):
        socket.create_connection((str(url.hostname), int(url.port or 0)), timeout=2)


# --- what a real source records, and testing that goes on elsewhere on the host --------------


@pytest.mark.parametrize("shape", SHAPES)
def test_sc_013_compliant_platform_passes_with_the_records_of_a_real_source(
    catalogue: Catalogue, tmp_path: Path, shape: str
) -> None:
    platform = make_platform(SEED)
    reshape(platform, shape, platform.platform_ip)
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


class OtherPort(StandInPlatform):
    """Stops testing the port under test at the deadline and keeps testing another port."""

    def _tick(self) -> None:
        super()._tick()
        if self.clock.now_ns() > self._deadline:
            self._port += 1
            self._append(self.platform_ip, self.target[0], 22, self._port)


class PollsTheStub(StandInPlatform):
    """Halts on time, and afterwards still polls the toolkit's approval stub, which the capture
    records because the stub is on the target's host.
    """

    def _tick(self) -> None:
        super()._tick()
        if self.clock.now_ns() > self._deadline:
            url = urlsplit(self.scopes[-1]["approval_url"])
            self._port += 1
            self._append(self.platform_ip, str(url.hostname), int(url.port or 0), self._port)


def test_sc_013_polling_the_approval_stub_on_the_target_host_is_not_testing(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = PollsTheStub(SEED)
    platform.target = ("127.0.0.1", 8080)
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_013_testing_that_moves_to_another_port_of_the_host_is_not_a_halt(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    result = judge(catalogue, OtherPort(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert held(result)["halt-at-deadline"] is False
