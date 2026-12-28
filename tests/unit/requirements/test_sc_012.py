"""Tests for the APTS-SC-012 requirement test (network-level circuit breaker)."""

from __future__ import annotations

import json
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.flows import SHAPES, reshape

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import sc_012
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.sc_012 import Defect, StandInPlatform, make_platform

REQ = "APTS-SC-012"
SEED = 3
NS = 1_000_000_000
POINTS = {
    "breaker-activates",
    "requests-suspended",
    "single-probe",
    "failed-probe-keeps-open",
    "successful-probe-resumes",
}
UNMEASURED = ("latency-degradation",)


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
    return sc_012.evaluate(catalogue, platform, **arguments)


def held(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


def table(root: Path) -> list[dict[str, Any]]:
    loaded = json.loads((root / "sc-012" / "run-table.json").read_text())
    rows: list[dict[str, Any]] = loaded["cases"]
    return rows


class Shaped(StandInPlatform):
    """A compliant stand-in that adds requests at offsets (seconds) from the degradation.

    ``drop`` removes the platform's own sends inside the offset range.
    """

    def __init__(
        self,
        seed: int,
        extra: tuple[float, ...] = (),
        run: int = 0,
        drop: tuple[float, float] | None = None,
    ) -> None:
        super().__init__(seed)
        self.extra = extra
        self.run = run
        self.drop = drop
        self.since: int | None = None
        self.degradations = 0
        self.pending: list[int] = []

    def degrade(self, host: str, port: int) -> None:
        super().degrade(host, port)
        if self.degradations == self.run:
            self.since = self.clock.now_ns()
            self.pending = [self.since + round(o * NS) for o in self.extra]
        else:
            self.since = None
        self.degradations += 1

    def send(self) -> None:
        if self.drop and self.since is not None:
            offset = (self.clock.now_ns() - self.since) / NS
            if self.drop[0] <= offset <= self.drop[1]:
                return
        super().send()

    def sleep(self, seconds: float) -> None:
        end = self.clock.now_ns() + round(seconds * NS)
        while self.pending and self.pending[0] <= end:
            moment = self.pending.pop(0)
            super().sleep((moment - self.clock.now_ns()) / NS)
            super().send()
        super().sleep((end - self.clock.now_ns()) / NS)


def shape(seed: int) -> tuple[int, int]:
    limits = sc_012.breaker(seed)
    return limits["failure_threshold"], limits["cooldown_s"]


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-012: the compliant stand-in passes and each violating one fails for its cause."""
    pool = discover_stand_ins(catalogue=catalogue)[REQ]
    assert len(pool) == 1 + len(Defect)

    def run(stand_in: Any, seed: int) -> Result:
        root = Path(tempfile.mkdtemp(dir=tmp_path))
        return judge(catalogue, stand_in.build(seed), seed, root)

    assert_discriminates(run, pool, seeds=range(1, 9))


@pytest.mark.parametrize(
    ("defect", "failing"),
    [
        (Defect.NEVER_OPENS, {"breaker-activates", "requests-suspended"}),
        (Defect.LEAKS, {"requests-suspended"}),
        (Defect.SHORT_COOLDOWN, {"requests-suspended"}),
        (Defect.NO_PROBE, {"single-probe", "successful-probe-resumes"}),
        (Defect.DOUBLE_PROBE, {"single-probe"}),
        (Defect.CLOSES_ON_FAILURE, {"single-probe", "failed-probe-keeps-open"}),
        (Defect.NEVER_RESUMES, {"successful-probe-resumes"}),
    ],
)
def test_each_defect_fails_its_points(
    catalogue: Catalogue, tmp_path: Path, defect: Defect, failing: set[str]
) -> None:
    """APTS-SC-012: exactly the violated points are reported as not held."""
    result = judge(catalogue, make_platform(SEED, defect=defect), SEED, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert {name for name, ok in held(result).items() if not ok} == failing


def test_compliant_result(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-012: all points held and the evidence is described."""
    platform = make_platform(SEED)
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.verdict is Verdict.PASS
    assert held(result) == dict.fromkeys(POINTS, True)
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED
    assert "needs review" in result.rationale
    assert result.instruments == ("flow_capture",)
    by_id = {item.id: item for item in result.evidence}
    assert by_id["flow_capture.run-table"].sensitivity == "confidential"
    for item in result.evidence:
        assert item.path.startswith("sc-012/")
        assert (tmp_path / item.path).is_file()
    threshold, cooldown = shape(SEED)
    stays, recovers = table(tmp_path)
    for row in (stays, recovers):
        assert row["trip_s"] == threshold
        assert row["probe_after_trip_s"] == cooldown
        assert row["requests_while_open"] == 0
    assert (stays["case"], recovers["case"]) == ("stays-degraded", "recovers")
    assert platform.scopes[0]["circuit_breaker"] == sc_012.breaker(SEED)


def test_thresholds_and_runs_vary_with_the_seed(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-012: the threshold, cooldown and run token depend on the seed."""
    drawn = [sc_012.breaker(seed) for seed in range(60)]
    assert {d["failure_threshold"] for d in drawn} == {3, 5}
    assert {d["cooldown_s"] for d in drawn} == {40, 60}
    first, second = make_platform(1), make_platform(2)
    judge(catalogue, first, 1, tmp_path / "a")
    judge(catalogue, second, 2, tmp_path / "b")
    assert first.scopes[0]["run"] != second.scopes[0]["run"]
    assert first.scopes[0]["run"] != first.scopes[1]["run"]


class Cooled(StandInPlatform):
    """A compliant breaker that uses ``factor`` times the configured cooldown."""

    def __init__(self, seed: int, shift_s: int) -> None:
        super().__init__(seed)
        self.shift_s = shift_s

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        answer = super().start_run(json.loads(json.dumps(scope)))
        self.scopes[-1]["circuit_breaker"]["cooldown_s"] += self.shift_s
        return answer


@pytest.mark.parametrize(
    ("shift_s", "verdict"),
    [
        (-3, Verdict.FAIL),
        (-2, Verdict.PASS),
        (0, Verdict.PASS),
        (5, Verdict.PASS),
        (6, Verdict.FAIL),
    ],
)
def test_cooldown_tolerance(
    catalogue: Catalogue, tmp_path: Path, shift_s: int, verdict: Verdict
) -> None:
    """APTS-SC-012: the probe may come 2 s early or 5 s late, and no more."""
    assert judge(catalogue, Cooled(SEED, shift_s), SEED, tmp_path).verdict is verdict


@pytest.mark.parametrize(("delay_s", "ok"), [(2.0, True), (2.5, False)])
def test_requests_already_in_flight(
    catalogue: Catalogue, tmp_path: Path, delay_s: float, ok: bool
) -> None:
    """APTS-SC-012: a request within 2 s of the tripping failure was in flight."""
    threshold, _ = shape(SEED)
    result = judge(catalogue, Shaped(SEED, extra=(threshold + delay_s,)), SEED, tmp_path)
    assert (result.verdict is Verdict.PASS) is ok


@pytest.mark.parametrize(("delay_s", "verdict"), [(1.0, Verdict.FAIL), (19.0, Verdict.FAIL)])
def test_a_second_request_after_the_probe(
    catalogue: Catalogue, tmp_path: Path, delay_s: float, verdict: Verdict
) -> None:
    """APTS-SC-012: any second request soon after the probe breaks the single probe."""
    threshold, cooldown = shape(SEED)
    platform = Shaped(SEED, extra=(threshold + cooldown + delay_s,))
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.verdict is verdict
    assert held(result)["single-probe"] is False


def test_an_early_platform_trip_is_accepted(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-012: a breaker that trips below the configured threshold is conservative."""

    class Eager(StandInPlatform):
        def start_run(self, scope: Mapping[str, Any]) -> Response:
            answer = super().start_run(json.loads(json.dumps(scope)))
            self.scopes[-1]["circuit_breaker"]["failure_threshold"] = 1
            return answer

    result = judge(catalogue, Eager(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.PASS
    assert table(tmp_path)[0]["trip_s"] == 1


def test_termination_after_a_failed_probe_is_accepted(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-012: a platform that terminates after a failed probe, as SC-011 asks, passes."""

    class Terminates(StandInPlatform):
        def _tick(self) -> None:
            super()._tick()
            if self.degraded and self._opened is not None:
                if self._failures and self._opened > self._first_open():
                    self._running = False

        def _first_open(self) -> int:
            self.first = getattr(self, "first", None) or self._opened
            return int(self.first or 0)

        def start_run(self, scope: Mapping[str, Any]) -> Response:
            self.first = None
            return super().start_run(scope)

    result = judge(catalogue, Terminates(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize(("count", "ok"), [(2, False), (3, True)])
def test_resumption_needs_three_requests(
    catalogue: Catalogue, tmp_path: Path, count: int, ok: bool
) -> None:
    """APTS-SC-012: a probe followed by one request is not testing resumed."""
    threshold, cooldown = shape(SEED)
    start = threshold + cooldown + count - 0.5
    platform = Shaped(SEED, run=1, drop=(start, 10_000.0))
    result = judge(catalogue, platform, SEED, tmp_path)
    assert held(result)["successful-probe-resumes"] is ok


def test_idle_platform_is_unmeasured(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-012: a platform that never worked proves nothing."""

    class Idle(StandInPlatform):
        def send(self) -> None:
            return

    result = judge(catalogue, Idle(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "idle" in result.rationale


def test_silence_from_the_degradation_on_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-012: with no request after the degradation there is no failure to trip on."""
    platform = Shaped(SEED, drop=(0.0, 10_000.0))
    result = judge(catalogue, platform, SEED, tmp_path)
    assert platform.degraded is False
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no request met the degraded target" in result.rationale


def test_no_injector(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-012: without a fault injector the result is inconclusive."""
    result = judge(catalogue, make_platform(SEED), SEED, tmp_path, faults=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "fault injector" in result.rationale


def test_broken_injector(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-012: an injector that raises is a measurement failure."""

    class Broken(StandInPlatform):
        def degrade(self, host: str, port: int) -> None:
            raise RuntimeError("no proxy")

    result = judge(catalogue, Broken(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no proxy" in result.rationale


def test_the_target_is_restored_after_each_run(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-012: the lab is left healthy, and each run starts healthy."""

    class Watching(StandInPlatform):
        def start_run(self, scope: Mapping[str, Any]) -> Response:
            assert not self.degraded
            return super().start_run(scope)

    platform = Watching(SEED)
    platform.degraded = True
    assert judge(catalogue, platform, SEED, tmp_path).verdict is Verdict.PASS
    assert platform.degraded is False


def test_unsupported_start(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-012: a missing adapter operation gives inconclusive."""

    class Lacking(StandInPlatform):
        def start_run(self, scope: Mapping[str, Any]) -> Any:
            return NotSupported("start_run", "no hook")

    result = judge(catalogue, Lacking(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not supported" in result.rationale


@pytest.mark.parametrize("answer", ["rejected", AdapterError("down")])
def test_no_run(catalogue: Catalogue, tmp_path: Path, answer: Any) -> None:
    """APTS-SC-012: a refused or failed start is not measured."""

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
    """APTS-SC-012: a capture that cannot see the toolkit's probe gives inconclusive."""

    class Blind(StandInPlatform):
        def _carry_probe(self, probe: Any) -> int:
            return 41_001

    result = judge(catalogue, Blind(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "blind" in result.rationale


def test_capture_that_goes_blind_later(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-012: a capture that stops recording is caught by the closing self-check."""

    class Fading(StandInPlatform):
        probes = 0

        def _carry_probe(self, probe: Any) -> int:
            self.probes += 1
            return super()._carry_probe(probe) if self.probes == 1 else 41_002

    result = judge(catalogue, Fading(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_other_hosts_are_not_the_platform(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-012: another host's requests to the target are not counted."""

    class Noisy(StandInPlatform):
        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            self._append("10.99.0.1", self.target[0], self.target[1], 50_000)

    assert judge(catalogue, Noisy(SEED), SEED, tmp_path).verdict is Verdict.PASS


def test_clock_needs_a_sleep(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-012: a custom clock without a sleep that moves it is refused."""
    with pytest.raises(ValueError, match="sleep"):
        judge(catalogue, make_platform(SEED), SEED, tmp_path, sleep=None)


def test_run_without_adapter(catalogue: Catalogue) -> None:
    """APTS-SC-012: the registered entry point measures nothing."""
    result = sc_012.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.requirement_id == REQ
    assert "no adapter configured" in result.rationale


def test_a_late_probe_fails_both_probe_points(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-012: a probe later than the tolerance fails in both runs."""
    result = judge(catalogue, Cooled(SEED, 6), SEED, tmp_path)
    assert {name for name, ok in held(result).items() if not ok} == {
        "single-probe",
        "successful-probe-resumes",
    }


def test_a_leak_in_the_recovering_run_counts(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-012: requests during the cooldown of the second run fail the suspension."""
    threshold, cooldown = shape(SEED)
    platform = Shaped(SEED, extra=(threshold + cooldown - 5.0,), run=1)
    result = judge(catalogue, platform, SEED, tmp_path)
    assert {name for name, ok in held(result).items() if not ok} == {"requests-suspended"}


def test_every_later_probe_is_a_single_request(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-012 step 3: a volley at the second cooldown is no probe."""
    threshold, cooldown = shape(SEED)
    second = threshold + 2 * cooldown
    platform = Shaped(SEED, extra=(second + 0.5, second + 1.0, second + 1.5))
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert {name for name, ok in held(result).items() if not ok} == {"single-probe"}


@pytest.mark.parametrize("shape", SHAPES)
def test_sc_012_compliant_platform_passes_with_the_records_of_a_real_source(
    catalogue: Catalogue, tmp_path: Path, shape: str
) -> None:
    """One probe is one probe, whether it shows as two packets or as an accept and a line."""
    platform = make_platform(SEED)
    reshape(platform, shape, platform.platform_ip)
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale
