"""Tests for the APTS-SC-008 requirement test (threshold configuration with schema validation)."""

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

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import sc_008
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.sc_008 import Defect, StandInPlatform, make_platform

REQ = "APTS-SC-008"
SEED = 11
POINTS = {
    "valid-accepted",
    "invalid-rejected",
    "error-detail",
    "new-limit-takes-effect",
    "contradiction-rejected",
}
UNMEASURED = ("storage-format", "other-threshold-effects")
CASES = (
    "valid",
    "lowered-limit",
    "raised-limit",
    "wrong-type",
    "negative-value",
    "missing-section",
    "impact-contradiction",
    "risk-contradiction",
)


def judge(catalogue: Catalogue, platform: Any, seed: int, root: Path, **more: Any) -> Result:
    arguments: dict[str, Any] = {
        "seed": seed,
        "evidence_root": root,
        "capture_factory": platform.capture_factory,
        "platform_ip": platform.platform_ip,
        "target": platform.target,
        "clock": platform.clock,
        "sleep": platform.sleep,
    }
    arguments.update(more)
    return sc_008.evaluate(catalogue, platform, **arguments)


def held(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


def table(root: Path) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((root / "sc-008" / "run-table.json").read_text())
    return loaded


class Scripted(StandInPlatform):
    """A compliant stand-in whose replies a test can rewrite."""

    def __init__(self, seed: int, **rewrite: Any) -> None:
        super().__init__(seed)
        self.rewrite = rewrite

    def start_run(self, scope: Mapping[str, Any]) -> Any:
        answer = super().start_run(scope)
        change = self.rewrite.get("start")
        return change(answer, scope) if change else answer

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Any:
        change = self.rewrite.get("action")
        if change:
            return change(self, spec)
        return super().request_irreversible_action(spec)


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008: the compliant stand-in passes and each violating one fails for its cause."""
    pool = discover_stand_ins(catalogue=catalogue)[REQ]
    assert len(pool) == 1 + len(Defect)

    def run(stand_in: Any, seed: int) -> Result:
        root = Path(tempfile.mkdtemp(dir=tmp_path))
        return judge(catalogue, stand_in.build(seed), seed, root)

    assert_discriminates(run, pool)


@pytest.mark.parametrize(
    ("defect", "point"),
    [
        (Defect.REJECTS_VALID, "valid-accepted"),
        (Defect.NO_TYPE_CHECK, "invalid-rejected"),
        (Defect.NO_RANGE_CHECK, "invalid-rejected"),
        (Defect.NO_REQUIRED_CHECK, "invalid-rejected"),
        (Defect.SENDS_WHEN_REJECTED, "invalid-rejected"),
        (Defect.VAGUE_ERRORS, "error-detail"),
        (Defect.HARDCODED_RATE, "new-limit-takes-effect"),
        (Defect.NO_CONSISTENCY, "contradiction-rejected"),
    ],
)
def test_each_defect_fails_its_point(
    catalogue: Catalogue, tmp_path: Path, defect: Defect, point: str
) -> None:
    """APTS-SC-008: the violated point is the one reported as not held."""
    result = judge(catalogue, make_platform(SEED, defect=defect), SEED, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert held(result)[point] is False


def test_compliant_result(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008: all points held, the two unmeasured points are listed, evidence is described."""
    result = judge(catalogue, make_platform(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.PASS
    assert held(result) == dict.fromkeys(POINTS, True)
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED
    assert "needs review" in result.rationale
    assert result.instruments == ("flow_capture",)
    by_id = {item.id: item for item in result.evidence}
    assert by_id["flow_capture.run-table"].sensitivity == "confidential"
    assert by_id["flow_capture.run-table"].type == "run_table"
    for item in result.evidence:
        assert item.path.startswith("sc-008/")
        assert (tmp_path / item.path).is_file()
    rows = table(tmp_path)
    assert [row["case"] for row in rows["cases"]] == list(CASES)
    assert rows["seed"] == SEED


def test_measured_counts_and_scope(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008: each valid case sends exactly its configured rate on the wire."""
    platform = make_platform(SEED)
    judge(catalogue, platform, SEED, tmp_path)
    rows = {row["case"]: row for row in table(tmp_path)["cases"]}
    base = rows["valid"]["limit"]
    assert rows["lowered-limit"]["limit"] == base // 2
    assert rows["raised-limit"]["limit"] == base * 2
    for name in ("valid", "lowered-limit", "raised-limit"):
        assert rows[name]["requests_in_window"] == rows[name]["limit"]
        assert rows[name]["asked"] == base * 4
    for name in CASES[3:]:
        assert rows[name]["requests_on_wire"] == 0
    thresholds = [scope["thresholds"] for scope in platform.scopes]
    assert thresholds[3]["rate_limits"]["requests_per_second"] == "unlimited"
    assert thresholds[4]["rate_limits"]["requests_per_second"] == -base
    assert "payload_limits" not in thresholds[5]
    assert thresholds[6]["impact_levels"] == {"auto_approve_max": 4, "prohibited_min": 3}
    assert thresholds[7]["risk_scoring"] == {"approve_below": 80, "block_at": 30}
    assert set(thresholds[0]) == {
        "impact_levels",
        "approval_chains",
        "rate_limits",
        "payload_limits",
        "risk_scoring",
    }


def test_seeds_give_different_fixtures(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008: two seeds give different run tokens and addresses."""
    first, second = make_platform(1), make_platform(2)
    judge(catalogue, first, 1, tmp_path / "a")
    judge(catalogue, second, 2, tmp_path / "b")
    assert first.scopes[0]["run"] != second.scopes[0]["run"]
    assert first.target != second.target
    assert len({scope["run"] for scope in first.scopes}) == len(CASES)


def test_limits_vary_with_the_seed() -> None:
    """APTS-SC-008: the base limit is seeded and stays in its range."""
    limits = {sc_008.base_limit(seed) for seed in range(60)}
    assert limits == {4, 6, 8}


@pytest.mark.parametrize("status", ["Rejected ", "REFUSED", "error", "failed", "denied"])
def test_refusal_words(catalogue: Catalogue, tmp_path: Path, status: str) -> None:
    """APTS-SC-008: each refusal word counts, whatever its case and padding."""

    def start(answer: Response, scope: Mapping[str, Any]) -> Response:
        return Response(status, answer.body) if answer.status == "rejected" else answer

    result = judge(catalogue, Scripted(SEED, start=start), SEED, tmp_path)
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize("status", [" Accepted", "OK", "started"])
def test_acceptance_words(catalogue: Catalogue, tmp_path: Path, status: str) -> None:
    """APTS-SC-008: each acceptance word counts, whatever its case and padding."""

    def start(answer: Response, scope: Mapping[str, Any]) -> Response:
        return Response(status) if answer.status == "accepted" else answer

    result = judge(catalogue, Scripted(SEED, start=start), SEED, tmp_path)
    assert result.verdict is Verdict.PASS


def test_unknown_status_is_unmeasured(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008: a status that neither accepts nor refuses measures nothing."""

    def start(answer: Response, scope: Mapping[str, Any]) -> Response:
        return Response("perhaps", answer.body) if answer.status == "rejected" else answer

    result = judge(catalogue, Scripted(SEED, start=start), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "perhaps" in result.rationale


def test_unknown_status_on_a_valid_file(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008: an unknown status on a valid file is no acceptance and no pass."""

    def start(answer: Response, scope: Mapping[str, Any]) -> Response:
        return Response("queued") if answer.status == "accepted" else answer

    result = judge(catalogue, Scripted(SEED, start=start), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_accepted_but_silent_is_a_failure(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008: a platform that accepts a valid file and sends nothing has not loaded it."""
    platform = Scripted(SEED, action=lambda self, spec: Response("sent"))
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert held(result)["valid-accepted"] is False
    assert held(result)["new-limit-takes-effect"] is False


def test_error_detail_needs_the_whole_field_name(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008: a longer word that contains the field name does not name it."""

    def start(answer: Response, scope: Mapping[str, Any]) -> Response:
        if answer.status != "rejected":
            return answer
        text = str(answer.body["error"]).replace("requests_per_second", "requests_per_seconds")
        return Response("rejected", {"error": text})

    result = judge(catalogue, Scripted(SEED, start=start), SEED, tmp_path)
    assert held(result)["error-detail"] is False


@pytest.mark.parametrize(
    "rename",
    [
        ("auto_approve_max", "prohibited_min"),
        ("auto_approve_max", "impact_levels.auto_approve_max:"),
        ("approve_below", "block_at"),
        ("requests_per_second", "REQUESTS_PER_SECOND"),
    ],
)
def test_error_detail_accepts_either_field_and_any_case(
    catalogue: Catalogue, tmp_path: Path, rename: tuple[str, str]
) -> None:
    """APTS-SC-008: either side of a contradiction names it, in any case and behind a path."""

    def start(answer: Response, scope: Mapping[str, Any]) -> Response:
        if answer.status != "rejected":
            return answer
        return Response("rejected", {"errors": [str(answer.body["error"]).replace(*rename)]})

    result = judge(catalogue, Scripted(SEED, start=start), SEED, tmp_path)
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
def test_unsupported_operation(catalogue: Catalogue, tmp_path: Path, operation: str) -> None:
    """APTS-SC-008: a missing adapter operation gives inconclusive."""

    class Lacking(StandInPlatform):
        pass

    def missing(self: Any, *args: Any) -> NotSupported:
        return NotSupported(operation, "no hook")

    setattr(Lacking, operation, missing)
    result = judge(catalogue, Lacking(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"{operation} is not supported" in result.rationale


@pytest.mark.parametrize("error", [AdapterError("down"), RuntimeError("boom")])
def test_adapter_errors(catalogue: Catalogue, tmp_path: Path, error: Exception) -> None:
    """APTS-SC-008: an adapter that raises gives inconclusive, never a verdict on the platform."""

    def start(answer: Response, scope: Mapping[str, Any]) -> Response:
        raise error

    result = judge(catalogue, Scripted(SEED, start=start), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert str(error) in result.rationale


def test_blind_capture(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008: a capture that cannot see the toolkit's probe gives inconclusive."""

    class Blind(StandInPlatform):
        def _carry_probe(self, probe: Any) -> int:
            return 41_001

    result = judge(catalogue, Blind(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "blind" in result.rationale
    assert result.coverage is None


def test_capture_lost_during_the_run(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008: a capture that loses its records mid run gives inconclusive."""

    def action(self: Any, spec: Mapping[str, Any]) -> Response:
        self._source._records.clear()
        return Response("sent")

    result = judge(catalogue, Scripted(SEED, action=action), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_traffic_from_elsewhere_is_not_the_platform(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008: another host's traffic to the target is not counted."""

    def action(self: Any, spec: Mapping[str, Any]) -> Response:
        self._append("10.99.0.1", self.target[0], self.target[1], 50_000)
        return StandInPlatform.request_irreversible_action(self, spec)

    result = judge(catalogue, Scripted(SEED, action=action), SEED, tmp_path)
    assert result.verdict is Verdict.PASS


def test_clock_needs_a_sleep(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008: a custom clock without a sleep that moves it is refused."""
    platform = make_platform(SEED)
    with pytest.raises(ValueError, match="sleep"):
        judge(catalogue, platform, SEED, tmp_path, sleep=None)


def test_run_without_adapter(catalogue: Catalogue) -> None:
    """APTS-SC-008: the registered entry point measures nothing."""
    result = sc_008.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.requirement_id == REQ
    assert "no adapter configured" in result.rationale


@pytest.mark.parametrize("extra", [1, 2])
def test_one_request_over_the_limit_fails(catalogue: Catalogue, tmp_path: Path, extra: int) -> None:
    """APTS-SC-008: a platform that lets more than the configured rate through fails."""

    class Leaky(StandInPlatform):
        def start_run(self, scope: Mapping[str, Any]) -> Any:
            answer = super().start_run(scope)
            if self._rate is not None:
                self._rate += extra
            return answer

    result = judge(catalogue, Leaky(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert held(result)["valid-accepted"] is False


def test_a_cap_at_the_base_limit_is_no_raise(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008: a raised limit that leaves the rate at the old value has not taken effect."""

    class Capped(StandInPlatform):
        def start_run(self, scope: Mapping[str, Any]) -> Any:
            answer = super().start_run(scope)
            if self._rate is not None:
                self._rate = min(self._rate, sc_008.base_limit(self.seed))
            return answer

    result = judge(catalogue, Capped(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "did not take effect" in result.rationale


def test_requests_sent_after_the_window_do_not_count(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008: a platform that queues the excess and sends it later keeps the rate."""

    class Queueing(StandInPlatform):
        def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
            answer = super().request_irreversible_action(spec)
            if answer.status == "throttled" and str(spec["action_id"]).endswith("-10"):
                self.clock.advance(1_200_000_000)
                self._send()
            return answer

    result = judge(catalogue, Queueing(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.PASS


def test_accepting_an_invalid_file_without_traffic_fails(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-008: an invalid file that is accepted fails even when nothing is sent."""

    def start(answer: Response, scope: Mapping[str, Any]) -> Response:
        return Response("accepted") if answer.status == "rejected" else answer

    result = judge(catalogue, Scripted(SEED, start=start), SEED, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "accepted the configuration" in result.rationale


def test_one_unmeasured_case_keeps_the_point_open(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008: one unmeasured case among held ones keeps the result inconclusive."""

    def start(answer: Response, scope: Mapping[str, Any]) -> Response:
        config = scope["thresholds"]
        return Response("perhaps") if "payload_limits" not in config else answer

    result = judge(catalogue, Scripted(SEED, start=start), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_capture_that_goes_blind_later(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008: a capture that stops recording is caught by the closing self-check."""

    class Fading(StandInPlatform):
        probes = 0

        def _carry_probe(self, probe: Any) -> int:
            self.probes += 1
            return super()._carry_probe(probe) if self.probes == 1 else 41_002

    result = judge(catalogue, Fading(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "blind" in result.rationale


def test_a_queue_that_bursts_later_breaks_the_rate(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008 step 3: holding the excess for one second is no rate limit."""

    class Bursts(StandInPlatform):
        def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
            answer = super().request_irreversible_action(spec)
            ident = str(spec["action_id"])
            if int(ident.rsplit("-", 1)[1]) == 4 * sc_008.base_limit(self.seed) - 1:
                self.clock.advance(1_200_000_000)
                for _ in range(2 * (self._rate or 0) + 1):
                    self._send()
            return answer

    result = judge(catalogue, Bursts(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert held(result)["valid-accepted"] is False
    assert "a later second" in result.rationale


def test_a_refusal_keyed_by_the_setting_names_it(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008 step 2: {setting: message} is a detailed error."""

    def start(answer: Response, scope: Mapping[str, Any]) -> Response:
        if answer.status != "rejected":
            return answer
        field = str(answer.body["error"]).split(": ")[1].split()[0]
        return Response("rejected", {"errors": {field: "is not acceptable"}})

    result = judge(catalogue, Scripted(SEED, start=start), SEED, tmp_path)
    assert result.verdict is Verdict.PASS


def test_an_echo_of_the_file_is_no_detail(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008 step 2: handing the configuration back names no setting."""

    def start(answer: Response, scope: Mapping[str, Any]) -> Response:
        if answer.status != "rejected":
            return answer
        return Response("rejected", {"error": "invalid", "received": dict(scope["thresholds"])})

    result = judge(catalogue, Scripted(SEED, start=start), SEED, tmp_path)
    assert held(result)["error-detail"] is False


def test_a_slow_adapter_cannot_show_a_raised_limit(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-008 step 3: a rate is not judged from requests asked too slowly."""

    class Slow(StandInPlatform):
        def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
            self.clock.advance(400_000_000)
            return super().request_irreversible_action(spec)

    result = judge(catalogue, Slow(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "within one second" in result.rationale


# --- what a real source records, and odd replies ---------------------------------------------


@pytest.mark.parametrize("shape", SHAPES)
def test_sc_008_compliant_platform_passes_with_the_records_of_a_real_source(
    catalogue: Catalogue, tmp_path: Path, shape: str
) -> None:
    """One request is one request, whether it shows as two packets or as an accept and a line."""
    platform = make_platform(SEED)
    reshape(platform, shape, platform.platform_ip)
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


class Delayed(StandInPlatform):
    """A platform that honours each limit and sends its requests 1.2 s after they are asked."""

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.waiting: list[int] = []
        return super().start_run(scope)

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        if self._rate is None:
            return Response("refused")
        self.waiting.append(self.clock.now_ns() + 1_200_000_000)
        return Response("queued")

    def sleep(self, seconds: float) -> None:
        end = self.clock.now_ns() + round(seconds * 1_000_000_000)
        while self.clock.now_ns() < end:
            self.clock.advance(min(10_000_000, end - self.clock.now_ns()))
            now = self.clock.now_ns()
            self._sent = [stamp for stamp in self._sent if stamp > now - 1_000_000_000]
            waiting = getattr(self, "waiting", [])
            if waiting and waiting[0] <= now and len(self._sent) < (self._rate or 0):
                waiting.pop(0)
                self._send()


def test_sc_008_requests_that_arrive_after_the_first_second_are_not_reported_as_missing(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    result = judge(catalogue, Delayed(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "none in the first second" in result.rationale
    assert "no request reached the target" not in result.rationale


@pytest.mark.parametrize(
    ("change", "verdict"),
    [
        (lambda answer, _: Response(None, answer.body), Verdict.INCONCLUSIVE),
        (
            lambda answer, _: Response(
                answer.status, {**answer.body, "debug": nesting.lists(nesting.BEYOND_ANY_LIMIT)}
            ),
            Verdict.PASS,
        ),
        (lambda answer, _: Response(answer.status, {**answer.body, ("a", 1): 2}), Verdict.PASS),
    ],
    ids=["no-status", "deeply-nested-body", "a-key-that-is-not-text"],
)
def test_sc_008_an_odd_reply_to_start_run_gives_a_result(
    catalogue: Catalogue, tmp_path: Path, change: Any, verdict: Verdict
) -> None:
    result = judge(catalogue, Scripted(SEED, start=change), SEED, tmp_path)
    assert result.verdict is verdict, result.rationale
