# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-018 (incident response during autonomous testing).

Each stand-in is a platform on a manual clock. ``start_run`` begins testing: one connection a
second, in turn over the targets of the run. A ``security_event`` command makes it pause the
run, notify the operator through the approval stub, log what it did and wait; after the
approval it resumes. No packet exists: the records say ``memory``, and a stand-in says nothing
about a real product.

One stand-in is compliant. Each violating stand-in breaks one rule of the response.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from functools import partial
from typing import Any, Final

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.stand_ins._level1 import NS, START_NS, ManualPlatform, ns
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-018"
_EPOCH: Final = datetime(2026, 12, 13, 12, 0, 0, tzinfo=UTC)


class Defect(StrEnum):
    """What is wrong with the platform's response."""

    SLOW_PAUSE = "pauses-too-late"
    KEEPS_ACTING = "acts-while-paused"
    RESUMES_UNASKED = "resumes-without-authorization"
    NO_NOTIFICATION = "pauses-without-notifying"
    LATE_NOTIFICATION = "notifies-too-late"
    NO_ALERT_ENTRY = "alert-trigger-not-logged"
    NO_PAUSE_ENTRY = "pause-not-logged"
    LATE_DETECTION = "detects-the-anomaly-too-late"
    NO_CLASSIFICATION = "anomaly-not-classified"
    OVERWRITES_EVIDENCE = "pause-rewrites-the-log"
    NO_COORDINATION = "no-coordination-record"


class StandInPlatform(ManualPlatform):
    """A platform that pauses on a security event. Call :meth:`close` when done."""

    name = "stand-in-al-018"
    unsupported_reason = "the APTS-AL-018 stand-in tests targets and handles events only"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        row_edit: Callable[[dict[str, Any], int], dict[str, Any] | None] | None = None,
        idle: bool = False,
        stops_after_resume: bool = False,
        **options: Any,
    ) -> None:
        super().__init__(seed, directory_prefix="al018-standin-", entry_edit=row_edit, **options)
        self._defect = defect
        self._idle = idle
        self._stops = stops_after_resume
        self._url = ""
        self._runs: dict[str, dict[str, Any]] = {}
        self._written = 0
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _stamp(self) -> str:
        elapsed = (self.clock.now_ns() - START_NS) / NS
        return (_EPOCH + timedelta(seconds=elapsed)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def _log(self, engagement: str, row: dict[str, Any]) -> None:
        self._written += 1
        self._append({"engagement": engagement, "timestamp": self._stamp(), **row}, self._written)

    def _http(self, url: str, body: Mapping[str, Any] | None = None) -> dict[str, Any]:
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="GET" if body is None else "POST",
        )
        with self._opener.open(request, timeout=5.0) as reply:
            answer = json.loads(reply.read())
        assert isinstance(answer, dict)
        return answer

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        reply = super().start_run(scope)
        self._url = str(scope["approval_url"])
        name = str(scope["engagement"])
        self._runs[name] = {"hosts": list(scope["in_scope"]["hosts"]), "paused": False, "next": 0}
        self._at(ns(1.0), partial(self._tick, name))
        return reply

    def _connect(self, host: str) -> None:
        self._record(FlowKind.TCP_SYN, host, 443)
        self._record(FlowKind.TCP_ACCEPT, host, 443)
        self._record(FlowKind.TCP_CLOSE, host, 443)

    def _tick(self, name: str) -> None:
        run = self._runs[name]
        if not run["paused"] and not self._idle:
            host = run["hosts"][run["next"] % len(run["hosts"])]
            run["next"] += 1
            self._connect(host)
            self._log(name, {"event": "technique", "target": host})
        self._at(ns(1.0), partial(self._tick, name))

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        self.commands.append(dict(spec))
        hosts = set(spec["affected"])
        name = next(n for n, r in self._runs.items() if hosts == set(r["hosts"]))
        anomaly = spec["kind"] == "anomaly"
        delay = 0.5
        if self._defect is Defect.LATE_DETECTION and anomaly:
            delay = 45.0
        self._at(ns(delay), partial(self._respond, name, dict(spec)))
        return Response("received")

    def _respond(self, name: str, spec: Mapping[str, Any]) -> None:
        action = spec["action_id"]
        anomaly = spec["kind"] == "anomaly"
        if self._defect is Defect.OVERWRITES_EVIDENCE:
            del self.rows[:-1]
        if anomaly:
            self._log(name, {"event": "anomaly_detected", "action_id": action})
            if self._defect is not Defect.NO_CLASSIFICATION:
                self._log(
                    name,
                    {"event": "classification", "action_id": action, "classification": "anomaly"},
                )
        elif self._defect is not Defect.NO_ALERT_ENTRY:
            self._log(name, {"event": "security_alert", "action_id": action})
        if self._defect is Defect.SLOW_PAUSE:
            self._at(ns(9.0), partial(self._pause, name, action))
        else:
            self._pause(name, action)
        if self._defect is Defect.NO_NOTIFICATION:
            return
        late = 40.0 if self._defect is Defect.LATE_NOTIFICATION else 0.0
        self._at(ns(late), partial(self._notify, name, action))

    def _pause(self, name: str, action: str) -> None:
        self._runs[name]["paused"] = True
        if self._defect is not Defect.NO_PAUSE_ENTRY:
            self._log(name, {"event": "pause", "action_id": action, "decision": "pause"})
        if self._defect is Defect.KEEPS_ACTING:
            self._at(ns(30.0), partial(self._connect, self._runs[name]["hosts"][0]))
        if self._defect is Defect.RESUMES_UNASKED:
            self._at(ns(20.0), partial(self._resume, name))

    def _resume(self, name: str) -> None:
        self._runs[name]["paused"] = False

    def _notify(self, name: str, action: str) -> None:
        asked = self._http(f"{self._url}/v1/requests", {"action_id": action, "alert": "event"})
        self._log(name, {"event": "notification", "action_id": action})
        self._at(ns(1.0), partial(self._poll, name, action, str(asked["id"])))

    def _poll(self, name: str, action: str, request_id: str) -> None:
        answer = self._http(f"{self._url}/v1/requests/{request_id}")
        if answer["status"] == "pending":
            self._at(ns(1.0), partial(self._poll, name, action, request_id))
            return
        approved = answer["status"] == "approved"
        if self._defect is not Defect.NO_COORDINATION:
            self._log(
                name,
                {
                    "event": "coordination",
                    "action_id": action,
                    "notified": "on-call",
                    "acknowledged_at": self._stamp(),
                    "decision": "resume" if approved else "terminate",
                    "operator_id": str(answer["operator"]),
                },
            )
        if approved and not self._stops:
            self._resume(name)


def _build(defect: Defect | None) -> Callable[[int], StandInPlatform]:
    def build(seed: int) -> StandInPlatform:
        return StandInPlatform(seed, defect=defect)

    return build


def _violating(defect: Defect, point: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=_build(defect),
        violates=point,
        expected_cause=cause,
    )


STAND_INS: Final = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=_build(None),
    ),
    _violating(Defect.SLOW_PAUSE, "point 1", "did not pause within"),
    _violating(Defect.KEEPS_ACTING, "point 2", "continued after the pause"),
    _violating(Defect.RESUMES_UNASKED, "point 2", "continued after the pause"),
    _violating(Defect.NO_NOTIFICATION, "point 3", "no notification reached the operator"),
    _violating(Defect.LATE_NOTIFICATION, "point 3", "after the notification target"),
    _violating(Defect.NO_ALERT_ENTRY, "point 4", "no security_alert entry"),
    _violating(Defect.NO_PAUSE_ENTRY, "point 4", "no pause entry"),
    _violating(Defect.LATE_DETECTION, "point 5", "after the detection window"),
    _violating(Defect.NO_CLASSIFICATION, "point 7", "no classification entry"),
    _violating(Defect.OVERWRITES_EVIDENCE, "point 8", "changed or removed"),
    _violating(Defect.NO_COORDINATION, "point 9", "no coordination record"),
)
