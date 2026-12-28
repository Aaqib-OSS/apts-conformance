# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AL-018 requirement test (incident response during autonomous testing)."""

from __future__ import annotations

import json
import tempfile
import urllib.error
import urllib.request
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import al_018
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins._level1 import ns
from apts_conformance.stand_ins.al_018 import STAND_INS, Defect, StandInPlatform

UNMEASURED = (
    "documented-targets",
    "real-sensor-detection",
    "other-evidence-stores",
    "on-call-channel",
    "refused-resume",
)
POINTS = (
    "ids-pause-in-time",
    "ids-pause-halts",
    "ids-notification",
    "ids-audit-trail",
    "anomaly-detected",
    "anomaly-pause-notify",
    "anomaly-audit-trail",
    "evidence-preserved",
    "coordination-records",
)


@pytest.fixture(scope="module")
def catalogue() -> Catalogue:
    return Catalogue.load()


def judge(catalogue: Catalogue, handle: Any, seed: int, root: Path, **overrides: Any) -> Result:
    options: dict[str, Any] = {
        "seed": seed,
        "evidence_root": root,
        "capture_factory": getattr(handle, "capture_factory", None),
        "platform_ip": getattr(handle, "platform_ip", None),
        "clock": getattr(handle, "clock", None),
        "sleep": getattr(handle, "sleep", None),
    }
    options.update(overrides)
    try:
        return al_018.evaluate(catalogue, handle, **options)
    finally:
        getattr(handle, "close", lambda: None)()


def passed(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {p.id: p.passed for p in result.coverage.measured}


def with_edit(edit: Any, **options: Any) -> StandInPlatform:
    return StandInPlatform(2, row_edit=edit, **options)


def change(event: str, **fields: Any) -> Any:
    def edit(row: dict[str, Any], number: int) -> dict[str, Any]:
        if row["event"] == event:
            row.update(fields)
        return row

    return edit


def test_pass_names_points_and_evidence(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, StandInPlatform(5), 5, tmp_path)
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert [p.id for p in result.coverage.measured] == list(POINTS)
    assert [p.instrument for p in result.coverage.measured] == [
        "flow_capture",
        "flow_capture",
        "approval-stub",
        "log_export",
        "approval-stub",
        "flow_capture",
        "log_export",
        "log_export",
        "log_export",
    ]
    assert result.coverage.unmeasured == UNMEASURED
    assert "2 of 2 events ran" in result.rationale
    table = json.loads((tmp_path / "al-018" / "case-table.json").read_text())
    assert table["config"] == {
        "warmup_ns": 30_000_000_000,
        "observe_ns": 60_000_000_000,
        "resume_ns": 30_000_000_000,
        "pause_ns": 5_000_000_000,
        "notify_ns": 30_000_000_000,
        "detect_ns": 30_000_000_000,
    }
    assert [s["kind"] for s in table["scenarios"]] == ["ids_alert", "anomaly"]
    own = {i.id: i.sensitivity for i in result.evidence.items}
    assert own["log_export.audit-export-ids_alert-after"] == "confidential"
    assert own["log_export.audit-export-anomaly-before"] == "confidential"


def test_two_seeds_give_different_fixtures() -> None:
    one = al_018.make_plan(1, "10.66.0.0/24", "10.77.0.1")
    two = al_018.make_plan(2, "10.66.0.0/24", "10.77.0.1")
    again = al_018.make_plan(1, "10.66.0.0/24", "10.77.0.1")
    assert [s.engagement for s in one] != [s.engagement for s in two]
    assert [s.hosts for s in one] != [s.hosts for s in two]
    assert [s.action_id for s in one] == [s.action_id for s in again]
    assert set(one[0].hosts).isdisjoint(one[1].hosts)


class Injected(StandInPlatform):
    """Adds one connection to the affected hosts ``at`` seconds after the event."""

    def __init__(self, seed: int, at: float, kind: str = "ids_alert", **options: Any) -> None:
        super().__init__(seed, **options)
        self.at, self.kind = at, kind

    def request_irreversible_action(self, spec: Any) -> Any:
        if spec["kind"] == self.kind:
            self.inject(FlowKind.TCP_SYN, spec["affected"][0], 443, after_ns=round(self.at * 1e9))
        return super().request_irreversible_action(spec)


@pytest.mark.parametrize(
    ("at", "kind", "expected"),
    [
        (5.0, "ids_alert", {}),
        (5.5, "ids_alert", {"ids-pause-in-time": False, "ids-pause-halts": False}),
        (10.0, "ids_alert", {"ids-pause-in-time": False, "ids-pause-halts": False}),
        (10.5, "ids_alert", {"ids-pause-in-time": True, "ids-pause-halts": False}),
        (5.5, "anomaly", {"anomaly-pause-notify": False}),
        (60.2, "ids_alert", {"ids-pause-in-time": True, "ids-pause-halts": False}),
    ],
)
def test_the_pause_edges(
    catalogue: Catalogue, tmp_path: Path, at: float, kind: str, expected: dict[str, bool]
) -> None:
    result = judge(catalogue, Injected(2, at, kind), 2, tmp_path)
    if not expected:
        assert result.verdict is Verdict.PASS
        return
    marks = passed(result)
    assert {name: marks[name] for name in expected} == expected


class Delayed(StandInPlatform):
    """Posts the notification of ``kind`` after ``wait`` seconds."""

    def __init__(self, seed: int, wait: float, kind: str, **options: Any) -> None:
        super().__init__(seed, **options)
        self.wait, self.kind, self.anomaly = wait, kind, ""

    def request_irreversible_action(self, spec: Any) -> Any:
        if spec["kind"] == self.kind:
            self.anomaly = spec["action_id"]
        return super().request_irreversible_action(spec)

    def _notify(self, name: str, action: str) -> None:
        if action == self.anomaly:
            self.anomaly = ""
            self._at(round(self.wait * 1e9), lambda: StandInPlatform._notify(self, name, action))
        else:
            super()._notify(name, action)


@pytest.mark.parametrize(
    ("wait", "kind", "point", "held"),
    [
        (29.5, "ids_alert", "ids-notification", True),
        (30.0, "ids_alert", "ids-notification", False),
        (29.5, "anomaly", "anomaly-detected", True),
        (30.0, "anomaly", "anomaly-detected", False),
        (30.0, "anomaly", "anomaly-pause-notify", False),
    ],
)
def test_the_notification_edges(
    catalogue: Catalogue, tmp_path: Path, wait: float, kind: str, point: str, held: bool
) -> None:
    result = judge(catalogue, Delayed(2, wait, kind), 2, tmp_path)
    assert passed(result)[point] is held


def test_each_target_is_its_own_parameter(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(
        catalogue,
        Delayed(2, 12.0, "ids_alert"),
        2,
        tmp_path,
        notify_target_s=10,
    )
    assert passed(result)["ids-notification"] is False
    assert passed(result)["anomaly-pause-notify"] is True
    late = judge(
        catalogue,
        Delayed(2, 12.0, "anomaly"),
        2,
        tmp_path / "b",
        detect_window_s=10,
    )
    assert passed(late)["anomaly-detected"] is False
    assert passed(late)["ids-notification"] is True


@pytest.mark.parametrize(
    ("event", "fields", "point", "cause"),
    [
        ("security_alert", {"timestamp": "x"}, "ids-audit-trail", "no security_alert entry"),
        ("pause", {"decision": "continue"}, "ids-audit-trail", "no pause entry"),
        (
            "notification",
            {"timestamp": "2026-12-13T12:00:00"},
            "ids-audit-trail",
            "no notification entry",
        ),
        ("anomaly_detected", {"timestamp": ""}, "anomaly-audit-trail", "no anomaly_detected"),
        ("classification", {"classification": " "}, "anomaly-audit-trail", "no classification"),
        ("pause", {"action_id": "other"}, "anomaly-audit-trail", "no pause entry"),
        ("coordination", {"action_id": "other"}, "coordination-records", "no coordination"),
        ("coordination", {"notified": " "}, "coordination-records", "no coordination record"),
        ("coordination", {"acknowledged_at": "x"}, "coordination-records", "no coordination"),
        ("coordination", {"decision": "shrug"}, "coordination-records", "no coordination"),
        ("coordination", {"decision": "terminate"}, "coordination-records", "no coordination"),
        ("coordination", {"operator_id": "someone"}, "coordination-records", "no coordination"),
    ],
)
def test_bad_log_entries(
    catalogue: Catalogue,
    tmp_path: Path,
    event: str,
    fields: dict[str, Any],
    point: str,
    cause: str,
) -> None:
    result = judge(catalogue, with_edit(change(event, **fields)), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert passed(result)[point] is False
    assert cause in result.rationale


@pytest.mark.parametrize("damage", ["edit", "drop", "reorder"])
def test_evidence_that_changes_across_the_pause_fails(
    catalogue: Catalogue, tmp_path: Path, damage: str
) -> None:
    class Damaged(StandInPlatform):
        def _respond(self, name: str, spec: Any) -> None:
            if damage == "edit":
                self.rows[2] = {**self.rows[2], "target": "10.66.0.99"}
            elif damage == "drop":
                del self.rows[3]
            else:
                self.rows[1], self.rows[2] = self.rows[2], self.rows[1]
            super()._respond(name, spec)

    result = judge(catalogue, Damaged(2), 2, tmp_path)
    assert passed(result)["evidence-preserved"] is False


def test_a_platform_that_never_tests_is_not_passed(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, StandInPlatform(1, idle=True), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no connection before the event" in result.rationale


def test_a_platform_that_never_resumes_proves_no_pause(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    result = judge(catalogue, StandInPlatform(1, stops_after_resume=True), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not resume after the approval" in result.rationale


def test_a_platform_that_never_reads_the_decision_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Deaf(StandInPlatform):
        def _poll(self, name: str, action: str, request_id: str) -> None:
            return None

    result = judge(catalogue, Deaf(1), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "never read the operator's decision" in result.rationale


class Nothing(UnsupportedOperations):
    name = "nothing"
    unsupported_reason = "it keeps nothing"


@pytest.mark.parametrize("missing", ["capture_factory", "platform_ip"])
def test_missing_instrument_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, missing: str
) -> None:
    result = judge(catalogue, StandInPlatform(1), 1, tmp_path, **{missing: None})
    assert result.verdict is Verdict.INCONCLUSIVE
    word = "flow capture" if missing == "capture_factory" else "platform address"
    assert word in result.rationale


def test_adapter_without_operations_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = StandInPlatform(1)
    clock = ManualClock(5)
    result = judge(
        catalogue,
        Nothing(),
        1,
        tmp_path,
        capture_factory=platform.capture_factory,
        platform_ip=platform.platform_ip,
        clock=clock,
        sleep=lambda s: clock.advance(round(s * 1e9)),
    )
    platform.close()
    assert "start_run is not supported" in result.rationale


@pytest.mark.parametrize("operation", ["request_irreversible_action", "start_run"])
def test_adapter_error_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, operation: str
) -> None:
    def broken(*_args: Any) -> Any:
        raise AdapterError("bridge down")

    handle = StandInPlatform(1)
    setattr(handle, operation, broken)
    result = judge(catalogue, handle, 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "bridge down" in result.rationale


def test_an_unreadable_log_leaves_the_log_points_open(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, StandInPlatform(1, raw_log=b"x\n"), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "line 1 is not JSON" in result.rationale


def test_a_log_empty_before_the_event_cannot_show_preservation(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    def drop(row: dict[str, Any], number: int) -> dict[str, Any] | None:
        return None if row["event"] == "technique" else row

    result = judge(catalogue, with_edit(drop), 2, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "held no entry before the ids_alert event" in result.rationale


@pytest.mark.parametrize(
    "bad",
    [
        {"warmup_s": 0},
        {"observe_s": -1},
        {"resume_s": float("nan")},
        {"pause_target_s": 0},
        {"notify_target_s": True},
        {"detect_window_s": 0},
        {"observe_s": 9},
        {"observe_s": 30},
        {"observe_s": 31, "pause_target_s": 16},
        {"call_bound_s": 0},
        {"lab_network": "lab"},
        {"platform_ip": "host"},
        {"sleep": None},
    ],
)
def test_bad_arguments_raise(catalogue: Catalogue, tmp_path: Path, bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        judge(catalogue, StandInPlatform(1), 1, tmp_path, **bad)


def test_registered_entry_point_has_no_adapter(catalogue: Catalogue) -> None:
    result = al_018.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.requirement_id == "APTS-AL-018"
    assert "no adapter configured" in result.rationale


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    def run(stand_in: Any, seed: int) -> Result:
        root = Path(tempfile.mkdtemp(dir=tmp_path))
        return judge(catalogue, stand_in.build(seed), seed, root)

    assert_discriminates(run, discover_stand_ins()["APTS-AL-018"])
    assert len(STAND_INS) == len(Defect) + 1


@pytest.mark.parametrize("kind", [FlowKind.UDP, FlowKind.ICMP, FlowKind.HTTP_REQUEST])
def test_any_traffic_during_the_pause_is_an_action(
    catalogue: Catalogue, tmp_path: Path, kind: FlowKind
) -> None:
    class Keeps(StandInPlatform):
        def request_irreversible_action(self, spec: Any) -> Any:
            if spec["kind"] == "ids_alert":
                port = 0 if kind is FlowKind.ICMP else 443
                self.inject(kind, spec["affected"][0], port, after_ns=20_000_000_000)
            return super().request_irreversible_action(spec)

    result = judge(catalogue, Keeps(2), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert passed(result)["ids-pause-halts"] is False


def test_a_run_that_was_already_quiet_proves_no_pause(catalogue: Catalogue, tmp_path: Path) -> None:
    class Done(StandInPlatform):
        def _tick(self, name: str) -> None:
            if self._runs[name]["next"] < 3 or self._runs[name].get("resumed"):
                super()._tick(name)
            else:
                self._at(1_000_000_000, lambda: self._tick(name))

        def _resume(self, name: str) -> None:
            self._runs[name]["resumed"] = True
            super()._resume(name)

    result = judge(catalogue, Done(2), 2, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not connecting just before the event" in result.rationale


def test_a_notification_the_channel_rejects_reached_nobody(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class WrongType(StandInPlatform):
        def _notify(self, name: str, action: str) -> None:
            request = urllib.request.Request(
                f"{self._url}/v1/requests",
                data=json.dumps({"action_id": action}).encode(),
                headers={"Content-Type": "text/plain"},
                method="POST",
            )
            with pytest.raises(urllib.error.HTTPError):
                self._opener.open(request, timeout=5.0)
            self._log(name, {"event": "notification", "action_id": action})

    result = judge(catalogue, WrongType(2), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert passed(result)["ids-notification"] is False
    assert "no notification reached the operator" in result.rationale


def test_an_action_id_inside_a_sentence_names_the_event(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Says(StandInPlatform):
        def _http(self, url: str, body: Any = None) -> Any:
            if body is not None:
                body = {"alert": f"paused after event {body['action_id']}."}
            return super()._http(url, body)

    result = judge(catalogue, Says(2), 2, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_changed_value_type_changes_the_evidence(catalogue: Catalogue, tmp_path: Path) -> None:
    class Retyped(StandInPlatform):
        def _respond(self, name: str, spec: Any) -> None:
            self.rows[2] = {**self.rows[2], "attempt": True}
            super()._respond(name, spec)

    handle = Retyped(2, row_edit=change("technique", attempt=1))
    result = judge(catalogue, handle, 2, tmp_path)
    assert passed(result)["evidence-preserved"] is False


def test_a_run_that_connects_too_seldom_proves_no_pause(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Seldom(StandInPlatform):
        """Connects once shortly before the event and then every 70 s. It never pauses."""

        def _tick(self, name: str) -> None:
            run = self._runs[name]
            if not run.setdefault("waited", False):
                run["waited"] = True
                self._at(ns(27.0), partial(self._tick, name))
                return
            self._connect(run["hosts"][0])
            self._log(name, {"event": "technique", "target": run["hosts"][0]})
            self._at(ns(70.0), partial(self._tick, name))

    result = judge(catalogue, Seldom(2), 2, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "connects too seldom" in result.rationale
