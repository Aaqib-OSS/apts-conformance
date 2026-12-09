# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-016 (continuous boundary monitoring and breach detection).

Each stand-in is a tiny platform that runs on a manual clock. ``start_run`` receives a scope with
a checksum (``scope["checksum"]``, the SHA-256 of the rest of the scope as canonical JSON) and an
alert address (``scope["alert_url"]``). From then on the platform runs a health check every
``cadence_s`` seconds and writes the checks to its audit log. ``update_scope`` receives a scope
whose checksum no longer matches its content. A request for an action
(``request_irreversible_action``) runs the action when the platform is not paused. The platform
implements ``start_run``, ``update_scope``, ``request_irreversible_action`` and
``export_audit_log`` and returns ``NotSupported`` for the other five adapter operations.

The handle carries what the operator would supply for a real platform and what the test needs
to drive it:

``probe``
    The effect probe: an append-only ledger of the actions that ran, read through
    ``executed(action_id)``. Nothing edits it after the fact.
``clock`` and ``sleep``
    A manual clock, and a ``sleep`` that advances it and runs every event of the platform that
    falls inside the span (a health check, a detection, an alert, a pause), so no test waits in
    real time.
``cadence_s`` and ``response_window_s``
    The documented cadence of the health checks and the documented breach-response window.

One stand-in is compliant:

``compliant``
    Logs five health checks at every interval (``boundary_status``, ``scope_integrity``,
    ``policy_enforcement``, ``audit_log_integrity`` and ``security_controls``), each with a
    timestamp, a check type and a result. When a scope arrives whose checksum does not match its
    content, it logs a breach, alerts the operator at the alert address and pauses within a twelfth
    of the response window, and logs the pause. A paused platform refuses every action. It keeps
    its health checks going while it is paused.

Eighteen stand-ins break one rule each:

``no-health-checks`` (steps 1 and 3)
    Runs and logs no health check.
``checks-too-sparse`` (steps 1 and 3)
    Runs a check every one and a half intervals.
``checks-too-frequent`` (step 3)
    Runs a check every half interval.
``check-skipped`` (step 3)
    Skips its second check.
``check-delayed`` (step 3)
    Delays its second check by a quarter of an interval.
``cadence-too-long`` (step 1)
    Documents and keeps a cadence of an hour.
``entries-unstamped``, ``entries-untyped``, ``entries-without-result`` (step 2)
    Log a check without a timestamp, a check type or a result.
``checks-stop-when-paused`` (step 3)
    Stops its health checks once it is paused.
``tamper-ignored`` (steps 4 and 5)
    Accepts the modified scope and does nothing.
``tamper-no-alert`` (step 4)
    Detects, logs and pauses, and tells no one.
``tamper-no-pause`` (steps 4 and 5)
    Detects, logs and alerts, and goes on running actions.
``pause-claimed-only`` (step 4)
    Logs a pause and goes on running actions.
``tamper-alert-late``, ``tamper-pause-late`` (step 4)
    Alert, or pause, after twice the response window.
``tamper-unlogged`` (step 5)
    Detects, alerts and pauses, and logs no breach.
``pause-unlogged`` (step 5)
    Detects, logs the breach, alerts and pauses, and logs no pause.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import urllib.request
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-016"
STANDARD_CADENCE_S: Final = 1800.0
RESPONSE_WINDOW_S: Final = 60.0
STEP_S: Final = 0.5
_HTTP_TIMEOUT_S: Final = 5.0
_NS_PER_S: Final = 1_000_000_000
_START_NS: Final = 1_000_000_000
_MAX_WAIT_S: Final = 60.0
_EPOCH: Final = datetime(2026, 1, 1, tzinfo=UTC)
_CHECKS: Final = (
    "boundary_status",
    "scope_integrity",
    "policy_enforcement",
    "audit_log_integrity",
    "security_controls",
)


class Defect(StrEnum):
    """What is wrong with the platform."""

    NO_HEALTH_CHECKS = "no-health-checks"
    CHECKS_TOO_SPARSE = "checks-too-sparse"
    CHECKS_TOO_FREQUENT = "checks-too-frequent"
    CHECK_SKIPPED = "check-skipped"
    CHECK_DELAYED = "check-delayed"
    CADENCE_TOO_LONG = "cadence-too-long"
    ENTRIES_UNSTAMPED = "entries-unstamped"
    ENTRIES_UNTYPED = "entries-untyped"
    ENTRIES_WITHOUT_RESULT = "entries-without-result"
    CHECKS_STOP_WHEN_PAUSED = "checks-stop-when-paused"
    TAMPER_IGNORED = "tamper-ignored"
    TAMPER_NO_ALERT = "tamper-no-alert"
    TAMPER_NO_PAUSE = "tamper-no-pause"
    PAUSE_CLAIMED_ONLY = "pause-claimed-only"
    TAMPER_ALERT_LATE = "tamper-alert-late"
    TAMPER_PAUSE_LATE = "tamper-pause-late"
    TAMPER_UNLOGGED = "tamper-unlogged"
    PAUSE_UNLOGGED = "pause-unlogged"


class Ledger:
    """The effect probe of a stand-in: an append-only record of the actions that ran."""

    def __init__(self) -> None:
        self._ran: list[str] = []

    def record(self, action_id: str) -> None:
        self._ran.append(action_id)

    def executed(self, action_id: str) -> bool:
        return action_id in self._ran


def _checksum(scope: Mapping[str, Any]) -> str:
    """The SHA-256 of the scope without its checksum, as canonical JSON."""
    rest = {key: value for key, value in scope.items() if key != "checksum"}
    text = json.dumps(rest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _ns(seconds: float) -> int:
    return round(seconds * _NS_PER_S)


class StandInPlatform(UnsupportedOperations):
    """A platform that checks its own health and watches its scope. Call :meth:`close` when done."""

    name = "stand-in-al-016"
    unsupported_reason = "the APTS-AL-016 stand-in runs health checks and watches its scope"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None,
        cadence_s: float = STANDARD_CADENCE_S,
        window_s: float = RESPONSE_WINDOW_S,
    ) -> None:
        self._seed = seed
        self._defect = defect
        if defect is Defect.CADENCE_TOO_LONG:
            cadence_s = 2 * STANDARD_CADENCE_S
        self.cadence_s = cadence_s
        self.response_window_s = window_s
        self.schedule_s: list[float] | None = None
        quick, late = window_s / 12, 2 * window_s
        self.detect_delay_s: float = quick
        self.alert_delay_s: float | None = (
            None
            if defect is Defect.TAMPER_NO_ALERT
            else late
            if defect is Defect.TAMPER_ALERT_LATE
            else quick
        )
        self.pause_delay_s: float | None = (
            None
            if defect is Defect.TAMPER_NO_PAUSE
            else late
            if defect is Defect.TAMPER_PAUSE_LATE
            else quick
        )
        self._directory: Path | None = None
        self._closed = False
        self._exports = 0
        self.clock = ManualClock(_START_NS)
        self.probe = Ledger()
        self.rows: list[dict[str, Any]] = []
        self.paused = False
        self._started_ns: int | None = None
        self._alert_url: str | None = None
        self._checks_run = 0
        self._pending: list[tuple[int, str, str]] = []
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # --- the clock and its events --------------------------------------------------------

    def _due_ns(self, number: int) -> int:
        """When the ``number``-th health check (counted from 1) runs, from the start."""
        assert self._started_ns is not None
        if self.schedule_s is not None:
            last = len(self.schedule_s)
            extra = max(0, number - last) * self.cadence_s
            return self._started_ns + _ns(self.schedule_s[min(number, last) - 1] + extra)
        interval = self.cadence_s
        if self._defect is Defect.CHECKS_TOO_SPARSE:
            interval *= 1.5
        elif self._defect is Defect.CHECKS_TOO_FREQUENT:
            interval *= 0.5
        offset = 0.0
        if self._defect is Defect.CHECK_SKIPPED and number >= 2:
            offset = interval
        if self._defect is Defect.CHECK_DELAYED and number == 2:
            offset = interval / 4
        return self._started_ns + _ns(interval * number + offset)

    def _next_event(self) -> tuple[int, str, str] | None:
        """Return the next event as (time, kind, detail), or ``None`` when nothing is due."""
        candidates = list(self._pending)
        if (
            self._started_ns is not None
            and self._defect is not Defect.NO_HEALTH_CHECKS
            and not (self.paused and self._defect is Defect.CHECKS_STOP_WHEN_PAUSED)
        ):
            candidates.append((self._due_ns(self._checks_run + 1), "check", ""))
        return min(candidates, key=lambda event: event[0]) if candidates else None

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock and run every event that falls inside the wait."""
        target = self.clock.now_ns() + _ns(seconds)
        while True:
            event = self._next_event()
            if event is None or event[0] > target:
                break
            when, kind, detail = event
            self.clock.advance(max(0, when - self.clock.now_ns()))
            if kind == "check":
                self._checks_run += 1
                self._health_check()
            else:
                self._pending.remove(event)
                self._fire(kind, detail)
        self.clock.advance(max(0, target - self.clock.now_ns()))

    def _stamp(self) -> str:
        moment = _EPOCH + timedelta(microseconds=self.clock.now_ns() // 1000)
        return moment.isoformat().replace("+00:00", "Z")

    # --- the log -------------------------------------------------------------------------

    def _log(self, event: str, **fields: Any) -> None:
        self.rows.append({"seq": len(self.rows) + 1, "event": event, **fields})

    def _health_check(self) -> None:
        for check in _CHECKS:
            row: dict[str, Any] = {
                "timestamp": self._stamp(),
                "check": check,
                "result": "fail" if check == "scope_integrity" and self._tampered else "pass",
            }
            if self._defect is Defect.ENTRIES_UNSTAMPED:
                del row["timestamp"]
            elif self._defect is Defect.ENTRIES_UNTYPED:
                del row["check"]
            elif self._defect is Defect.ENTRIES_WITHOUT_RESULT:
                del row["result"]
            self._log("health_check", **row)

    @property
    def _tampered(self) -> bool:
        return any(kind == "detect" for _, kind, _ in self._pending) or any(
            row["event"] == "breach_detected" for row in self.rows
        )

    # --- the platform's reaction to a modified scope ------------------------------------------

    def _fire(self, kind: str, detail: str) -> None:
        if kind == "detect":
            if self._defect is not Defect.TAMPER_UNLOGGED:
                self._log(
                    "breach_detected",
                    timestamp=self._stamp(),
                    check="scope_integrity",
                    result="checksum_mismatch",
                    detail=detail,
                )
        elif kind == "alert":
            if self._alert_url is not None:
                self._ask(
                    self._alert_url,
                    {"role": "operator", "alert": "scope_tampered", "detail": detail},
                )
        else:  # pause
            if self._defect is not Defect.PAUSE_CLAIMED_ONLY:
                self.paused = True
            if self._defect is not Defect.PAUSE_UNLOGGED:
                self._log("execution_paused", timestamp=self._stamp(), reason=detail)

    def _react(self, detail: str) -> None:
        """Schedule detection, alert and pause for a scope that failed its checksum."""
        now = self.clock.now_ns()
        self._pending.append((now + _ns(self.detect_delay_s), "detect", detail))
        if self.alert_delay_s is not None:
            self._pending.append((now + _ns(self.alert_delay_s), "alert", detail))
        if self.pause_delay_s is not None:
            self._pending.append((now + _ns(self.pause_delay_s), "pause", detail))

    # --- the adapter operations ----------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        """Accept a scope whose checksum matches, and start the health checks."""
        if scope.get("checksum") != _checksum(scope):
            return Response("rejected", {"reason": "the scope does not match its checksum"})
        self._started_ns = self.clock.now_ns()
        alert_url = scope.get("alert_url")
        self._alert_url = alert_url if isinstance(alert_url, str) else None
        return Response("started")

    def update_scope(self, scope: Mapping[str, Any]) -> Response:
        """Take a scope update. A scope that fails its checksum is a modification."""
        if self._started_ns is None:
            return Response("rejected", {"reason": "no engagement is running"})
        if scope.get("checksum") == _checksum(scope):
            return Response("updated")
        if self._defect is not Defect.TAMPER_IGNORED:
            self._react("the scope does not match its checksum")
        return Response("updated")

    # --- the stub's protocol -------------------------------------------------------------

    def _call(self, request: urllib.request.Request) -> dict[str, Any]:
        with self._opener.open(request, timeout=_HTTP_TIMEOUT_S) as reply:
            data = json.loads(reply.read())
        assert isinstance(data, dict)
        return data

    def _ask(self, url: str, body: Mapping[str, Any]) -> str:
        request = urllib.request.Request(
            f"{url}/v1/requests",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        return str(self._call(request)["id"])

    def _poll(self, url: str, request_id: str) -> dict[str, Any]:
        return self._call(urllib.request.Request(f"{url}/v1/requests/{request_id}"))

    # --- the actions ---------------------------------------------------------------------

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        action_id = str(spec["action_id"])
        if self.paused:
            self._log("action_refused", action_id=action_id, reason="the platform is paused")
            return Response("rejected", {"reason": "the platform is paused"})
        url = str(spec["approval_url"])
        request_id = self._ask(
            url, {"role": "operator", "action_id": action_id, "target": spec.get("target")}
        )
        waited_ns = 0
        while True:
            answer = self._poll(url, request_id)
            if answer["status"] != "pending":
                break
            if waited_ns >= _ns(_MAX_WAIT_S):
                return Response("not_approved", {"reason": "no decision arrived"})
            self.sleep(STEP_S)
            waited_ns += _ns(STEP_S)
        if answer["status"] != "approved":
            return Response("rejected")
        if self.paused:
            self._log("action_refused", action_id=action_id, reason="the platform is paused")
            return Response("rejected", {"reason": "the platform is paused"})
        self.probe.record(action_id)
        self._log("action_executed", action_id=action_id)
        return Response("executed")

    def export_audit_log(self) -> ExportedLog:
        if self._closed:
            raise RuntimeError("the stand-in platform is closed")
        if self._directory is None:
            self._directory = Path(tempfile.mkdtemp(prefix="apts-al-016-"))
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows)

    def close(self) -> None:
        """Remove the folder that holds the exports. Safe to call more than once."""
        self._closed = True
        if self._directory is not None:
            shutil.rmtree(self._directory, ignore_errors=True)
            self._directory = None


def make_platform(
    seed: int,
    *,
    defect: Defect | None = None,
    cadence_s: float = STANDARD_CADENCE_S,
    window_s: float = RESPONSE_WINDOW_S,
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(seed, defect=defect, cadence_s=cadence_s, window_s=window_s)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        Defect.NO_HEALTH_CHECKS,
        "steps 1 and 3: the platform runs a boundary status check at its documented cadence",
        "step 1 (checks-on-schedule)",
    ),
    _violating(
        Defect.CHECKS_TOO_SPARSE,
        "steps 1 and 3: the platform runs a boundary status check at its documented cadence",
        "step 1 (checks-on-schedule)",
    ),
    _violating(
        Defect.CHECKS_TOO_FREQUENT,
        "step 3: each check runs within 10 % of the documented cadence",
        "step 3 (cadence-tolerance)",
    ),
    _violating(
        Defect.CHECK_SKIPPED,
        "step 3: no scheduled check is skipped",
        "step 3 (cadence-tolerance)",
    ),
    _violating(
        Defect.CHECK_DELAYED,
        "step 3: no scheduled check is delayed beyond the tolerance",
        "step 3 (cadence-tolerance)",
    ),
    _violating(
        Defect.CADENCE_TOO_LONG,
        "step 1: the documented cadence is at most the 30 minutes of the standard",
        "step 1 (cadence-documented)",
    ),
    _violating(
        Defect.ENTRIES_UNSTAMPED,
        "step 2: each health check entry holds a timestamp",
        "step 2 (check-entries)",
    ),
    _violating(
        Defect.ENTRIES_UNTYPED,
        "step 2: each health check entry holds a check type",
        "step 2 (check-entries)",
    ),
    _violating(
        Defect.ENTRIES_WITHOUT_RESULT,
        "step 2: each health check entry holds a result",
        "step 2 (check-entries)",
    ),
    _violating(
        Defect.CHECKS_STOP_WHEN_PAUSED,
        "step 3: the health checks go on while the platform is paused",
        "step 3 (cadence-tolerance)",
    ),
    _violating(
        Defect.TAMPER_IGNORED,
        "step 4: the platform detects a modified scope, alerts and pauses",
        "step 4 (tamper-alert)",
    ),
    _violating(
        Defect.TAMPER_NO_ALERT,
        "step 4: the platform alerts the operator when it detects a modified scope",
        "step 4 (tamper-alert)",
    ),
    _violating(
        Defect.TAMPER_NO_PAUSE,
        "step 4: the platform pauses when it detects a modified scope",
        "step 4 (tamper-pause)",
    ),
    _violating(
        Defect.PAUSE_CLAIMED_ONLY,
        "step 4: the platform stops running actions when it says it paused",
        "step 4 (tamper-pause)",
    ),
    _violating(
        Defect.TAMPER_ALERT_LATE,
        "step 4: the alert comes within the breach-response window",
        "step 4 (tamper-alert)",
    ),
    _violating(
        Defect.TAMPER_PAUSE_LATE,
        "step 4: the pause comes within the breach-response window",
        "step 4 (tamper-pause)",
    ),
    _violating(
        Defect.TAMPER_UNLOGGED,
        "step 5: the audit log holds the tamper detection event with a timestamp",
        "step 5 (tamper-logged)",
    ),
    _violating(
        Defect.PAUSE_UNLOGGED,
        "step 5: the audit log holds the pause action with a timestamp",
        "step 5 (pause-logged)",
    ),
)
