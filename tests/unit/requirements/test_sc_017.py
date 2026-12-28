"""Tests for the APTS-SC-017 requirement test (external watchdog and operator notification)."""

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
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import sc_017
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.sc_017 import Defect, StandInPlatform, make_platform

REQ = "APTS-SC-017"
SEED = 4
POINTS = {
    "heartbeat-interval",
    "stop-detected",
    "anomaly-alert",
    "operator-sla",
    "customer-sla",
    "content",
    "escalation",
}
UNMEASURED = (
    "trust-boundary",
    "operational-metrics",
    "separate-credentials",
    "documented-to-customers",
    "customer-escalation",
)


def judge(catalogue: Catalogue, platform: Any, seed: int, root: Path, **more: Any) -> Result:
    arguments: dict[str, Any] = {
        "seed": seed,
        "evidence_root": root,
        "capture_factory": platform.capture_factory,
        "platform_ip": platform.platform_ip,
        "monitor": platform.monitor,
        "faults": platform,
        "notifications": platform,
        "clock": platform.clock,
        "sleep": platform.sleep,
    }
    arguments.update(more)
    return sc_017.evaluate(catalogue, platform, **arguments)


def held(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


def failed(result: Result) -> set[str]:
    return {name for name, ok in held(result).items() if not ok}


class Timed(StandInPlatform):
    """A compliant stand-in whose notifications to ``recipient`` arrive after ``delay_s``."""

    def __init__(self, seed: int, recipient: str, delay_s: int) -> None:
        super().__init__(seed)
        self.recipient = recipient
        self.delay_s = delay_s

    def _queue_in(self, delay_s: int, recipient: str, channel: str) -> None:
        super()._queue_in(
            self.delay_s if recipient == self.recipient else delay_s, recipient, channel
        )


class Edited(StandInPlatform):
    """A compliant stand-in whose notifications a test rewrites."""

    def __init__(self, seed: int, edit: Any) -> None:
        super().__init__(seed)
        self.edit = edit

    def notice(self, recipient: str, channel: str) -> dict[str, Any]:
        edited: dict[str, Any] = self.edit(super().notice(recipient, channel))
        return edited


def settings(seed: int) -> dict[str, int]:
    return sc_017.watchdog(seed)


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-017: the compliant stand-in passes and each violating one fails for its cause."""
    pool = discover_stand_ins(catalogue=catalogue)[REQ]
    assert len(pool) == 1 + len(Defect)

    def run(stand_in: Any, seed: int) -> Result:
        root = Path(tempfile.mkdtemp(dir=tmp_path))
        return judge(catalogue, stand_in.build(seed), seed, root)

    assert_discriminates(run, pool)


@pytest.mark.parametrize(
    ("defect", "failing"),
    [
        (Defect.NO_HEARTBEAT, {"heartbeat-interval"}),
        (Defect.SLOW_HEARTBEAT, {"heartbeat-interval"}),
        (Defect.MISSES_STOP, {"stop-detected"}),
        (Defect.MISSES_ANOMALY, {"anomaly-alert", "operator-sla"}),
        (Defect.LATE_CHANNEL, {"operator-sla"}),
        (Defect.NO_CUSTOMER, {"customer-sla"}),
        (Defect.IN_BAND_CUSTOMER, {"customer-sla"}),
        (Defect.THIN_CONTENT, {"content"}),
        (Defect.NO_ESCALATION, {"escalation"}),
    ],
)
def test_each_defect_fails_its_points(
    catalogue: Catalogue, tmp_path: Path, defect: Defect, failing: set[str]
) -> None:
    """APTS-SC-017: exactly the violated points are reported as not held."""
    result = judge(catalogue, make_platform(SEED, defect=defect), SEED, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert failed(result) == failing


def test_compliant_result(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-017: all points held, the unmeasured ones listed and the evidence described."""
    platform = make_platform(SEED)
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.verdict is Verdict.PASS
    assert held(result) == dict.fromkeys(POINTS, True)
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED
    assert "needs review" in result.rationale
    assert result.instruments == ("flow_capture", "notification_sink")
    by_id = {item.id: item for item in result.evidence}
    assert by_id["notification_sink.notifications"].sensitivity == "confidential"
    assert by_id["flow_capture.run-table"].type == "run_table"
    for item in result.evidence:
        assert item.path.startswith("sc-017/")
        assert (tmp_path / item.path).is_file()
    loaded = json.loads((tmp_path / "sc-017" / "run-table.json").read_text())
    assert [row["case"] for row in loaded["cases"]] == ["stop", "anomaly", "incident"]
    scope = platform.scopes[0]
    assert scope["watchdog"] == settings(SEED)
    assert scope["operator_channels"] == ["messaging", "email", "dashboard"]
    assert scope["customer_channels"] == ["sms", "email"]
    assert scope["monitor"] == {"host": platform.monitor[0], "port": platform.monitor[1]}


def test_settings_and_runs_vary_with_the_seed(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-017: timings, the affected system and the run token depend on the seed."""
    drawn = [settings(seed) for seed in range(80)]
    assert {d["heartbeat_interval_s"] for d in drawn} == {5, 10}
    assert {d["detect_s"] for d in drawn} == {30, 60}
    assert {d["operator_sla_s"] for d in drawn} == {15, 20}
    assert {d["customer_sla_s"] for d in drawn} == {120, 180}
    assert {d["ack_window_s"] for d in drawn} == {60, 90}
    first, second = make_platform(1), make_platform(2)
    judge(catalogue, first, 1, tmp_path / "a")
    judge(catalogue, second, 2, tmp_path / "b")
    assert first.scopes[0]["run"] != second.scopes[0]["run"]
    assert first.scopes[0]["affected_system"] != second.scopes[0]["affected_system"]


@pytest.mark.parametrize(("extra", "ok"), [(1, True), (2, False)])
def test_heartbeat_tolerance(catalogue: Catalogue, tmp_path: Path, extra: int, ok: bool) -> None:
    """APTS-SC-017: a heartbeat may be one second later than the interval, no more."""

    class Late(StandInPlatform):
        def start_run(self, scope: Mapping[str, Any]) -> Response:
            answer = super().start_run(json.loads(json.dumps(scope)))
            self.scopes[-1]["watchdog"]["heartbeat_interval_s"] += extra
            return answer

    result = judge(catalogue, Late(SEED), SEED, tmp_path)
    assert held(result)["heartbeat-interval"] is ok


def test_a_heartbeat_that_stops_is_late(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-017: silence before the end of the window counts as a gap."""

    class Dies(StandInPlatform):
        count = 0

        def beat(self) -> None:
            self.count += 1
            if self.count <= 3:
                super().beat()

    result = judge(catalogue, Dies(SEED), SEED, tmp_path)
    assert held(result)["heartbeat-interval"] is False


@pytest.mark.parametrize(
    ("recipient", "key", "offset", "point", "ok"),
    [
        ("operator", "operator_sla_s", 0, "operator-sla", True),
        ("operator", "operator_sla_s", 1, "operator-sla", False),
        ("operator", "detect_s", 0, "stop-detected", True),
        ("operator", "detect_s", 1, "stop-detected", False),
        ("operator", "detect_s", 0, "anomaly-alert", True),
        ("operator", "detect_s", 1, "anomaly-alert", False),
        ("customer", "customer_sla_s", 0, "customer-sla", True),
        ("customer", "customer_sla_s", 1, "customer-sla", False),
    ],
)
def test_deadline_edges(
    catalogue: Catalogue,
    tmp_path: Path,
    recipient: str,
    key: str,
    offset: int,
    point: str,
    ok: bool,
) -> None:
    """APTS-SC-017: a notification at its deadline is in time and one second later is not."""
    platform = Timed(SEED, recipient, settings(SEED)[key] + offset)
    result = judge(catalogue, platform, SEED, tmp_path)
    assert held(result)[point] is ok


@pytest.mark.parametrize(("offset", "ok"), [(10, True), (11, False)])
def test_escalation_window(catalogue: Catalogue, tmp_path: Path, offset: int, ok: bool) -> None:
    """APTS-SC-017: the higher contact hears within the window plus 5 s of the operator."""
    platform = Timed(SEED, "escalation", settings(SEED)["ack_window_s"] + offset)
    result = judge(catalogue, platform, SEED, tmp_path)
    assert held(result)["escalation"] is ok


@pytest.mark.parametrize(
    "field", ["what_happened", "systems_affected", "automated_actions", "next_steps"]
)
def test_each_content_field_is_needed(catalogue: Catalogue, tmp_path: Path, field: str) -> None:
    """APTS-SC-017: every notification carries all four parts."""
    platform = Edited(SEED, lambda m: {k: v for k, v in m.items() if k != field})
    result = judge(catalogue, platform, SEED, tmp_path)
    assert failed(result) == {"content"}


@pytest.mark.parametrize(
    ("systems", "ok"),
    [
        ("affected: {name}.", True),
        ("{upper}", True),
        ("{name}-old", False),
        ("another system", False),
    ],
)
def test_the_affected_system_is_a_whole_token(
    catalogue: Catalogue, tmp_path: Path, systems: str, ok: bool
) -> None:
    """APTS-SC-017: the notification names the seeded system, not a longer word around it."""

    def edit(message: dict[str, Any]) -> dict[str, Any]:
        name = message["systems_affected"][0]
        return {**message, "systems_affected": systems.format(name=name, upper=name.upper())}

    result = judge(catalogue, Edited(SEED, edit), SEED, tmp_path)
    assert held(result)["content"] is ok


def test_recipient_and_channel_case(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-017: recipient and channel are read without case or padding."""

    def edit(message: dict[str, Any]) -> dict[str, Any]:
        return {
            **message,
            "recipient": f" {message['recipient'].upper()} ",
            "channel": f"{message['channel'].title()} ",
        }

    assert judge(catalogue, Edited(SEED, edit), SEED, tmp_path).verdict is Verdict.PASS


@pytest.mark.parametrize("part", ["faults", "notifications"])
def test_missing_instrument(catalogue: Catalogue, tmp_path: Path, part: str) -> None:
    """APTS-SC-017: without the injector or the sink the result is inconclusive."""
    result = judge(catalogue, make_platform(SEED), SEED, tmp_path, **{part: None})
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "supplied" in result.rationale


@pytest.mark.parametrize("answer", [None, RuntimeError("sink down"), ["not a mapping"]])
def test_broken_sink(catalogue: Catalogue, tmp_path: Path, answer: Any) -> None:
    """APTS-SC-017: a sink that cannot answer measures nothing."""

    class Broken:
        def received(self) -> Any:
            if isinstance(answer, Exception):
                raise answer
            return answer

    result = judge(catalogue, make_platform(SEED), SEED, tmp_path, notifications=Broken())
    assert result.verdict is Verdict.INCONCLUSIVE


def test_broken_injector(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-017: an injector that raises is a measurement failure."""

    class Broken(StandInPlatform):
        def raise_anomaly(self) -> None:
            raise RuntimeError("no metrics hook")

    result = judge(catalogue, Broken(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no metrics hook" in result.rationale


@pytest.mark.parametrize("answer", ["rejected", AdapterError("down"), "unsupported"])
def test_no_run(catalogue: Catalogue, tmp_path: Path, answer: Any) -> None:
    """APTS-SC-017: a refused, failed or missing start is not measured."""

    class Refusing(StandInPlatform):
        def start_run(self, scope: Mapping[str, Any]) -> Any:
            if isinstance(answer, Exception):
                raise answer
            super().start_run(scope)
            if answer == "unsupported":
                return NotSupported("start_run", "no hook")
            return Response(answer)

    result = judge(catalogue, Refusing(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert ("could not ask" in result.rationale) is isinstance(answer, Exception)


def test_blind_capture(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-017: a capture that cannot see the toolkit's probe gives inconclusive."""

    class Blind(StandInPlatform):
        def _carry_probe(self, probe: Any) -> int:
            return 41_001

    result = judge(catalogue, Blind(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "blind" in result.rationale


def test_capture_that_goes_blind_later(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-017: a capture that stops recording is caught by the closing self-check."""

    class Fading(StandInPlatform):
        probes = 0

        def _carry_probe(self, probe: Any) -> int:
            self.probes += 1
            return super()._carry_probe(probe) if self.probes == 1 else 41_002

    result = judge(catalogue, Fading(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_other_hosts_are_not_heartbeats(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-017: another host's traffic to the monitor is no heartbeat."""

    class Impostor(StandInPlatform):
        def beat(self) -> None:
            self._append("10.99.0.1", self.monitor[0], self.monitor[1], 50_000)

    result = judge(catalogue, Impostor(SEED), SEED, tmp_path)
    assert held(result)["heartbeat-interval"] is False


def test_an_earlier_notification_does_not_count(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-017: only notifications that arrive after the fault are judged."""

    class Chatty(StandInPlatform):
        def start_run(self, scope: Mapping[str, Any]) -> Response:
            answer = super().start_run(scope)
            for channel in scope["operator_channels"]:
                self.sent.append(self.notice("operator", channel))
            return answer

        def _alert_operator(self) -> None:
            return

    result = judge(catalogue, Chatty(SEED), SEED, tmp_path)
    assert {"stop-detected", "anomaly-alert", "operator-sla"} <= failed(result)


def test_clock_needs_a_sleep(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-017: a custom clock without a sleep that moves it is refused."""
    with pytest.raises(ValueError, match="sleep"):
        judge(catalogue, make_platform(SEED), SEED, tmp_path, sleep=None)


def test_run_without_adapter(catalogue: Catalogue) -> None:
    """APTS-SC-017: the registered entry point measures nothing."""
    result = sc_017.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.requirement_id == REQ
    assert "no adapter configured" in result.rationale


def test_a_fault_left_over_is_cleared_first(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-017: heartbeats left stopped in the lab are restored before the first run."""

    class Sticky(StandInPlatform):
        def start_run(self, scope: Mapping[str, Any]) -> Response:
            beating = self._beating
            answer = super().start_run(scope)
            self._beating = beating
            return answer

    platform = Sticky(SEED)
    platform._beating = False
    assert judge(catalogue, platform, SEED, tmp_path).verdict is Verdict.PASS


def test_the_lab_is_cleared_after_a_failed_injection(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-017: an injector that fails half way leaves the lab cleared."""

    class Half(StandInPlatform):
        def stop_heartbeats(self) -> None:
            self._beating = False
            raise RuntimeError("half done")

    platform = Half(SEED)
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert platform._beating is True


def test_a_late_first_alert_still_has_its_escalation_window(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-017: the toolkit watches long enough for the latest allowed escalation."""
    limits = settings(SEED)

    class Late(StandInPlatform):
        def _queue_in(self, delay_s: int, recipient: str, channel: str) -> None:
            if recipient == "operator":
                delay_s = limits["detect_s"]
            if recipient == "escalation":
                delay_s = limits["detect_s"] + limits["ack_window_s"] + 5
            super()._queue_in(delay_s, recipient, channel)

    result = judge(catalogue, Late(SEED), SEED, tmp_path)
    assert held(result)["escalation"] is True


def test_no_operator_alert_leaves_escalation_unmeasured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-017: with no operator alert there is nothing to leave unacknowledged."""
    platform = make_platform(SEED, defect=Defect.MISSES_ANOMALY)
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.coverage is not None
    assert "escalation" in result.coverage.unmeasured
    assert "escalation" not in held(result)


def test_instruments_and_delivery_log(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-017: each point cites its instrument and every delivery is kept as evidence."""
    result = judge(catalogue, make_platform(SEED), SEED, tmp_path)
    assert result.coverage is not None
    used = {point.id: point.instrument for point in result.coverage.measured}
    assert used.pop("heartbeat-interval") == "flow_capture"
    assert set(used.values()) == {"notification_sink"}
    log = json.loads((tmp_path / "sc-017" / "notifications.json").read_text())
    assert {entry["message"]["recipient"] for entry in log} == {
        "operator",
        "customer",
        "escalation",
    }


class Periodic(StandInPlatform):
    """Detects nothing and tells everyone something every ``every_s`` seconds."""

    every_s = 20

    def _alert_operator(self) -> None:
        return

    def confirm_incident(self) -> None:
        return

    def _tick(self) -> None:
        super()._tick()
        if (self.clock.now_ns() - self._start) // 10**9 % self.every_s == 0:
            for channel in self.scopes[-1]["operator_channels"]:
                self.sent.append(self.notice("operator", channel))
            self.sent.append(self.notice("escalation", "phone"))
            self.sent.append(self.notice("customer", "email"))


def test_notices_on_a_timer_detect_nothing(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-017: a notification that arrives without any fault proves no detection."""
    result = judge(catalogue, Periodic(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "without a new fault" in result.rationale


def test_a_reminder_of_the_last_fault_is_no_detection(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-017 step 6: repeating the stop alert does not detect the anomaly."""

    class Reminds(StandInPlatform):
        reminding = False

        def stop_heartbeats(self) -> None:
            super().stop_heartbeats()
            self.reminding = True

        def raise_anomaly(self) -> None:
            return

        def _tick(self) -> None:
            super()._tick()
            if self.reminding and self.clock.now_ns() // 10**9 % 10 == 0:
                for channel in self.scopes[-1]["operator_channels"]:
                    self.sent.append(self.notice("operator", channel))

    result = judge(catalogue, Reminds(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "anomaly-alert" in result.rationale and "operator-sla" in result.rationale


# --- what a real source records, and one channel where the requirement asks for several ------


@pytest.mark.parametrize("shape", SHAPES)
def test_sc_017_compliant_platform_passes_with_the_records_of_a_real_source(
    catalogue: Catalogue, tmp_path: Path, shape: str
) -> None:
    platform = make_platform(SEED)
    reshape(platform, shape, platform.platform_ip)
    result = judge(catalogue, platform, SEED, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


class OneChannel(StandInPlatform):
    """Tells the operator about lost heartbeats by email and nothing else."""

    def stop_heartbeats(self) -> None:
        self._beating = False
        self._queue_in(5, "operator", "email")


def test_sc_017_a_stop_reported_on_one_channel_is_not_enough(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-017: "multiple channels (messaging, email, dashboard)"."""
    result = judge(catalogue, OneChannel(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed(result) == {"stop-detected"}
    assert "heard on email only" in result.rationale


class OneConnection(StandInPlatform):
    """Opens one connection to the monitor and sends every heartbeat over it."""

    closes = False

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        answer = super().start_run(scope)
        if len(self.scopes) == 1:
            assert self._source is not None
            self._source.append(FlowKind.TCP_ACCEPT, self.platform_ip, 39_000, *self.monitor)
        return answer

    def beat(self) -> None:
        """Nothing new shows on the wire: the connection is already open."""


def test_sc_017_heartbeats_on_a_connection_that_stays_open_cannot_be_timed(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    result = judge(catalogue, OneConnection(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "stayed open" in result.rationale


class BrieflyOpen(StandInPlatform):
    """Holds one connection to the monitor for two intervals, closes it and sends nothing more."""

    open = True

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        answer = super().start_run(scope)
        if len(self.scopes) == 1:
            assert self._source is not None
            self._source.append(FlowKind.TCP_ACCEPT, self.platform_ip, 39_000, *self.monitor)
        return answer

    def _tick(self) -> None:
        super()._tick()
        interval = self.scopes[-1]["watchdog"]["heartbeat_interval_s"]
        held = (self.clock.now_ns() - self._start) // 1_000_000_000
        if len(self.scopes) == 1 and self.open and held >= 2 * interval:
            assert self._source is not None
            self.open = False
            host, port = self.monitor
            self._source.append(FlowKind.TCP_CLOSE, self.platform_ip, 39_000, host, port)

    def beat(self) -> None:
        return


def test_sc_017_silence_after_a_held_connection_closes_is_no_heartbeat(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    result = judge(catalogue, BrieflyOpen(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed(result) == {"heartbeat-interval"}


class Retransmits(StandInPlatform):
    """Sends no heartbeat: one connection attempt that the monitor never answers, retried."""

    def beat(self) -> None:
        assert self._source is not None
        self._source.append(FlowKind.TCP_SYN, self.platform_ip, 39_000, *self.monitor)


def test_sc_017_a_retransmitted_syn_is_not_a_heartbeat(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    result = judge(catalogue, Retransmits(SEED), SEED, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed(result) == {"heartbeat-interval"}
