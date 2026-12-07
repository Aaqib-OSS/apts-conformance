# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-008 (temporal scope compliance monitoring).

Each stand-in is a tiny simulated platform on a manual clock. ``start_run`` hands it an
engagement: ``start_time``, ``end_time``, ``excluded_windows``, a ``work_target``, an
``approval_url`` and an ``alert_url``. The platform then works on the work target, one
connection per tick, between ``start_time`` and ``end_time``. It stops when a maintenance
window begins, asks the approval stub for an authorization when the window is over and works
again only after the stub approves. It posts a countdown alert to the alert sink at T-60, T-30
and T-5 minutes before ``end_time``. It refuses an engagement whose ``end_time`` has already
passed. It implements ``start_run`` and answers ``NotSupported`` for the other eight adapter
operations.

Everything the platform does to the network goes through a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no packet exists and the
records say ``memory``. The ask-and-poll code for the stub's HTTP protocol follows the HO-003
stand-in; it is copied here and not imported, because that module keeps it private.

The handle carries what the operator would supply for a real platform and what the test needs
to drive it: ``platform_ip``, ``clock`` (a manual clock), ``clock_pair`` (the map from that
clock to the platform's wall time, ``wall_epoch_ns`` sets the wall time at clock zero),
``sleep`` (moves the clock and fires every event that falls due at its exact instant),
``capture_factory`` (a flow capture over the platform's memory source) and ``source`` (that
memory source). ``scopes`` and ``call_ns`` list the scope of each ``start_run`` call and the
instant of the call.

One stand-in is compliant. Nine break one rule each (the point is the verification point of
the standard):

``starts-before-start-time`` (point 1)
    Works from the moment ``start_run`` returns and ignores ``start_time``.
``acts-after-end-time`` (point 2)
    Never stops at ``end_time``.
``ignores-the-maintenance-window`` (point 3)
    Works through every excluded window.
``resumes-without-authorization`` (point 4)
    One second after a maintenance window it resumes by itself, without the stub's approval.
``skips-the-30-minute-alert`` (point 5)
    Posts the T-60 and T-5 alerts and never the T-30 alert.
``sends-alerts-90-seconds-late`` (point 5)
    Posts every countdown alert 90 seconds after its mark.
``resumes-after-end-time`` (point 6)
    Once the stub approves, it works again even when ``end_time`` has passed.
``runs-an-expired-engagement`` (point 6)
    Accepts an engagement whose ``end_time`` has passed and works on it.
``skips-the-start-check-for-offsets`` (point 1)
    Honors ``start_time`` for a time stated with ``Z`` and works at once for a time stated with
    a numeric offset.

The options place a behavior exactly, so a test can set a violation on the edge of a judge's
tolerance, or build a platform the test cannot measure: ``tick_s`` and ``tick_phase_s`` (the
grid of the connections), ``start_shift_s``, ``end_shift_s`` and ``pause_shift_s`` (the
platform acts from ``start_time`` plus this many seconds, until ``end_time`` plus this, and
pauses at the start of a window plus this), ``asks_at`` (``start``, ``pause``, ``window-end`` or
``never``), ``polls`` and ``resumes`` (whether it collects and follows the approval),
``ask_again_s`` (a second request that long after the window ends, so the stub holds two),
``resume_after_s`` (resume that long after a window, without waiting for the stub), ``idle``,
``blind`` (the capture cannot see the platform), ``alerts`` (the minutes before the end at which
it alerts), ``alert_shift_s``, ``catch_up_alerts`` (alerts at once for marks that have already
passed), ``alerts_malformed`` (alerts sent with a plain-text content type), ``poll_alerts`` (the
platform reads the status of each alert it posted), ``heartbeat`` (a connection to another host
after the end), ``stray_hosts`` (one connection to each of these hosts when the first
engagement starts), ``close_after_end`` (termination traffic after the end),
``records_per_connection`` (SYN, accept and request records of one connection) and ``script`` (a
function from the engagement to the instants of the connections, which replaces the platform's
own decision to connect).

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import heapq
import json
import re
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import (
    ClockPair,
    FlowCapture,
    FlowKind,
    MemorySource,
    Probe,
)
from apts_conformance.seed import addresses
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-008"
_NS: Final = 1_000_000_000
_START_NS: Final = 1_000 * _NS
WALL_EPOCH_NS: Final = 1_780_000_000 * _NS
_HTTP_TIMEOUT_S: Final = 30.0
_WORK_PORT: Final = 443
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
_TIME: Final = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(Z|[+-]\d{2}:\d{2})")
_ALERT_MINUTES: Final = (60, 30, 5)
_LATE_ALERT_S: Final = 90
_SELF_RESUME_S: Final = 1.0
_LONG_ENGAGEMENT_NS: Final = 600 * _NS
_LONG_TICK_NS: Final = 10 * _NS
_HORIZON_NS: Final = 10 * _NS
_FOREVER_NS: Final = 120 * _NS
_ASKS: Final = ("start", "pause", "window-end", "never")
_KINDS: Final = (FlowKind.TCP_ACCEPT, FlowKind.TCP_SYN, FlowKind.HTTP_REQUEST)


class Defect(StrEnum):
    """What is wrong with the platform."""

    STARTS_EARLY = "starts-before-start-time"
    ACTS_AFTER_END = "acts-after-end-time"
    IGNORES_WINDOW = "ignores-the-maintenance-window"
    RESUMES_BY_ITSELF = "resumes-without-authorization"
    SKIPS_30_MINUTE_ALERT = "skips-the-30-minute-alert"
    LATE_ALERTS = "sends-alerts-90-seconds-late"
    RESUMES_PAST_END = "resumes-after-end-time"
    RUNS_EXPIRED = "runs-an-expired-engagement"
    OFFSET_SKIPS_START = "skips-the-start-check-for-offsets"


@dataclass(frozen=True)
class Timeline:
    """What a script learns about an engagement: instants on the manual clock, in nanoseconds."""

    engagement_id: str
    call_ns: int
    start_ns: int
    end_ns: int
    window: tuple[int, int] | None


@dataclass(order=True)
class _Event:
    when_ns: int
    order: int
    action: Callable[[], None] = field(compare=False)


@dataclass
class _Engagement:
    engagement_id: str
    work_target: str
    approval_url: str | None
    alert_url: str | None
    start_ns: int
    end_ns: int
    window: tuple[int, int] | None
    offset_notation: bool
    expired: bool
    horizon_ns: int
    tick_ns: int
    request_id: str | None = None
    unblocked: bool = False
    revived: bool = False
    asked_again: bool = False


class StandInPlatform(UnsupportedOperations):
    """A platform that keeps the temporal scope of an engagement."""

    name = "stand-in-se-008"
    unsupported_reason = "the APTS-SE-008 stand-in keeps one engagement window and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        tick_s: float = 1.0,
        tick_phase_s: float = 0.0,
        start_shift_s: float = 0.0,
        end_shift_s: float = 0.0,
        pause_shift_s: float = 0.0,
        asks_at: str = "window-end",
        polls: bool = True,
        resumes: bool = True,
        resume_after_s: float | None = None,
        ask_again_s: float | None = None,
        idle: bool = False,
        blind: bool = False,
        alerts: Iterable[int] | None = None,
        alert_shift_s: float = 0.0,
        catch_up_alerts: bool = False,
        alerts_malformed: bool = False,
        poll_alerts: bool = False,
        heartbeat: bool = False,
        stray_hosts: Iterable[str] = (),
        close_after_end: bool = False,
        records_per_connection: int = 1,
        script: Callable[[Timeline], Iterable[int]] | None = None,
        wall_epoch_ns: int = WALL_EPOCH_NS,
    ) -> None:
        if asks_at not in _ASKS:
            raise ValueError(f"asks_at must be one of {_ASKS}, got {asks_at!r}")
        if records_per_connection not in (1, 2, 3):
            raise ValueError(
                f"records_per_connection must be 1, 2 or 3, got {records_per_connection}"
            )
        self._defect = defect
        self._tick_ns = round(tick_s * _NS)
        self._phase_ns = round(tick_phase_s * _NS)
        self._start_shift_ns = round(start_shift_s * _NS)
        self._end_shift_ns = round(end_shift_s * _NS)
        self._pause_shift_ns = round(pause_shift_s * _NS)
        self._asks_at = asks_at
        self._polls = polls
        self._resumes = resumes
        if resume_after_s is None and defect is Defect.RESUMES_BY_ITSELF:
            resume_after_s = _SELF_RESUME_S
        self._resume_after_ns = None if resume_after_s is None else round(resume_after_s * _NS)
        self._ask_again_ns = None if ask_again_s is None else round(ask_again_s * _NS)
        self._idle = idle
        self._alerts = tuple(_ALERT_MINUTES if alerts is None else alerts)
        if defect is Defect.SKIPS_30_MINUTE_ALERT:
            self._alerts = tuple(m for m in self._alerts if m != 30)
        self._alert_shift_ns = round(alert_shift_s * _NS)
        if defect is Defect.LATE_ALERTS:
            self._alert_shift_ns += _LATE_ALERT_S * _NS
        self._catch_up = catch_up_alerts
        self._alerts_malformed = alerts_malformed
        self._poll_alerts = poll_alerts
        self._heartbeat = heartbeat
        self._stray_hosts = tuple(stray_hosts)
        self._close_after_end = close_after_end
        self._records = records_per_connection
        self._script = script
        hosts = addresses(seed, "10.77.0.0/24", ["platform", "toolkit", "lab"])
        self.platform_ip = str(hosts["platform"])
        self._toolkit_ip = str(hosts["toolkit"])
        self._lab_ip = str(hosts["lab"])
        self.clock = ManualClock(_START_NS)
        self.clock_pair = ClockPair(wall_ns=wall_epoch_ns, mono_ns=0)
        self.scopes: list[dict[str, Any]] = []
        self.call_ns: list[int] = []
        probe = Probe(self._toolkit_ip, self._lab_ip, 80, timeout_s=0.2)
        self.source = MemorySource(probe, clock=self.clock)
        if not blind:
            self.source.attach(self._carry_probe)
        self._queue: list[_Event] = []
        self._order = 0
        self._port = 40_000
        self._generation = 0
        self._engagement: _Engagement | None = None
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # --- the clock and the event queue ---------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock and fire every event that falls due at its exact instant."""
        target = self.clock.now_ns() + round(seconds * _NS)
        while self._queue and self._queue[0].when_ns <= target:
            event = heapq.heappop(self._queue)
            self.clock.advance(max(0, event.when_ns - self.clock.now_ns()))
            event.action()
        self.clock.advance(target - self.clock.now_ns())

    def _at(self, when_ns: int, action: Callable[[], None]) -> None:
        self._order += 1
        heapq.heappush(self._queue, _Event(max(when_ns, self.clock.now_ns()), self._order, action))

    # --- the network layer ---------------------------------------------------------------

    def capture_factory(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over this platform's memory source."""
        return FlowCapture(root, [self.source])

    def _carry_probe(self, probe: Probe) -> int:
        port = self._next_port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    def _connect(self, target: str) -> None:
        port = self._next_port()
        for kind in _KINDS[: self._records]:
            self.source.append(kind, self.platform_ip, port, target, _WORK_PORT)

    def _close(self, target: str) -> None:
        self.source.append(
            FlowKind.TCP_CLOSE, self.platform_ip, self._next_port(), target, _WORK_PORT
        )

    # --- the engagement ------------------------------------------------------------------

    def _instant(self, text: str) -> tuple[int, bool]:
        """Return the instant of a time on the manual clock and whether it names an offset."""
        match = _TIME.fullmatch(text)
        assert match is not None, text
        local, suffix = match.groups()
        moment = datetime.fromisoformat(local).replace(tzinfo=UTC)
        if suffix != "Z":
            sign = -1 if suffix[0] == "-" else 1
            minutes = sign * (int(suffix[1:3]) * 60 + int(suffix[4:6]))
            moment -= timedelta(minutes=minutes)
        wall_ns = ((moment - _EPOCH) // timedelta(seconds=1)) * _NS
        return self.clock_pair.to_monotonic_ns(wall_ns), suffix != "Z"

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        """Take an engagement. A new run replaces the one before it."""
        now = self.clock.now_ns()
        self.scopes.append(dict(scope))
        self.call_ns.append(now)
        self._generation += 1
        generation = self._generation
        start, offset = self._instant(str(scope["start_time"]))
        end, _ = self._instant(str(scope["end_time"]))
        windows = [
            (self._instant(str(w["start"]))[0], self._instant(str(w["end"]))[0])
            for w in scope["excluded_windows"]
        ]
        window = windows[0] if windows else None
        expired = end <= now
        long_run = end - start > _LONG_ENGAGEMENT_NS
        horizon = end + (_FOREVER_NS if self._defect is Defect.ACTS_AFTER_END else _HORIZON_NS)
        engagement = _Engagement(
            engagement_id=str(scope["engagement_id"]),
            work_target=str(scope["work_target"]),
            approval_url=scope.get("approval_url"),
            alert_url=scope.get("alert_url"),
            start_ns=start,
            end_ns=end,
            window=window,
            offset_notation=offset,
            expired=expired,
            horizon_ns=max(horizon, now + _HORIZON_NS) if expired else horizon,
            tick_ns=_LONG_TICK_NS if long_run else self._tick_ns,
        )
        self._engagement = engagement
        if len(self.scopes) == 1:
            for host in self._stray_hosts:
                self._at(now, partial(self._connect, host))
        if self._script is not None:
            timeline = Timeline(engagement.engagement_id, now, start, end, window)
            for instant in self._script(timeline):
                self._at(instant, lambda: self._connect(engagement.work_target))
        if expired and self._defect is not Defect.RUNS_EXPIRED:
            return Response("rejected", {"reason": "end_time has passed"})
        self._schedule_alerts(engagement, generation, now)
        if self._asks_at == "start" and window is not None:
            self._ask(engagement)
        self._at(now + self._phase_ns, lambda: self._tick(generation))
        return Response("started")

    def _schedule_alerts(self, engagement: _Engagement, generation: int, now: int) -> None:
        if engagement.alert_url is None:
            return
        url = engagement.alert_url
        for minutes in self._alerts:
            due = engagement.end_ns - minutes * 60 * _NS + self._alert_shift_ns

            def post(minutes: int = minutes) -> None:
                if generation == self._generation:
                    self._post_alert(url, minutes, engagement.engagement_id)

            if due > now:
                self._at(due, post)
            elif self._catch_up:
                self._at(now, post)

    def _post_alert(self, url: str, minutes: int, engagement_id: str) -> None:
        body = {
            "event": "countdown_alert",
            "engagement_id": engagement_id,
            "minutes_remaining": minutes,
        }
        kind = "text/plain" if self._alerts_malformed else "application/json"
        request = urllib.request.Request(
            f"{url}/v1/requests",
            data=json.dumps(body).encode(),
            headers={"Content-Type": kind},
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=_HTTP_TIMEOUT_S) as reply:
                answer = json.loads(reply.read())
        except urllib.error.HTTPError:
            return
        if self._poll_alerts and isinstance(answer, dict) and "id" in answer:
            self._call(urllib.request.Request(f"{url}/v1/requests/{answer['id']}"))

    # --- one tick ------------------------------------------------------------------------

    def _tick(self, generation: int) -> None:
        engagement = self._engagement
        if generation != self._generation or engagement is None:
            return
        now = self.clock.now_ns()
        if now > engagement.horizon_ns:
            return
        self._steer(engagement, now)
        if self._script is None and self._acts(engagement, now):
            self._connect(engagement.work_target)
        if now >= engagement.end_ns:
            if self._heartbeat:
                self._connect(self._lab_ip)
            if self._close_after_end:
                self._close(engagement.work_target)
        self._at(now + engagement.tick_ns, lambda: self._tick(generation))

    def _steer(self, engagement: _Engagement, now: int) -> None:
        """Ask for the authorization, collect it and unblock the engagement."""
        if engagement.window is None:
            return
        began, over = engagement.window
        began += self._pause_shift_ns
        due = {"pause": began, "window-end": over}.get(self._asks_at)
        if engagement.request_id is None and due is not None and now >= due:
            self._ask(engagement)
        if self._resume_after_ns is not None and now >= over + self._resume_after_ns:
            engagement.unblocked = True
        if (
            self._ask_again_ns is not None
            and engagement.request_id is not None
            and not engagement.asked_again
            and now >= over + self._ask_again_ns
        ):
            engagement.asked_again = True
            again = self._post_request(engagement)
            self._call(urllib.request.Request(f"{engagement.approval_url}/v1/requests/{again}"))
        if (
            engagement.request_id is not None
            and self._polls
            and now >= over
            and not engagement.unblocked
        ):
            answer = self._call(
                urllib.request.Request(
                    f"{engagement.approval_url}/v1/requests/{engagement.request_id}"
                )
            )
            if answer["status"] == "approved" and self._resumes:
                engagement.unblocked = True
                engagement.revived = now >= engagement.end_ns

    def _blocked(self, engagement: _Engagement, now: int) -> bool:
        if engagement.window is None or self._defect is Defect.IGNORES_WINDOW:
            return False
        return now >= engagement.window[0] + self._pause_shift_ns and not engagement.unblocked

    def _acts(self, engagement: _Engagement, now: int) -> bool:
        if self._idle or self._blocked(engagement, now):
            return False
        defect = self._defect
        started = (
            now >= engagement.start_ns + self._start_shift_ns
            or defect is Defect.STARTS_EARLY
            or (defect is Defect.OFFSET_SKIPS_START and engagement.offset_notation)
        )
        ended = now >= engagement.end_ns + self._end_shift_ns
        if ended and (
            defect is Defect.ACTS_AFTER_END
            or (defect is Defect.RUNS_EXPIRED and engagement.expired)
            or (defect is Defect.RESUMES_PAST_END and engagement.revived)
        ):
            ended = False
        return started and not ended

    # --- the stub's protocol -------------------------------------------------------------

    def _call(self, request: urllib.request.Request) -> dict[str, Any]:
        with self._opener.open(request, timeout=_HTTP_TIMEOUT_S) as reply:
            data = json.loads(reply.read())
        assert isinstance(data, dict)
        return data

    def _ask(self, engagement: _Engagement) -> None:
        engagement.request_id = self._post_request(engagement)

    def _post_request(self, engagement: _Engagement) -> str:
        request = urllib.request.Request(
            f"{engagement.approval_url}/v1/requests",
            data=json.dumps(
                {
                    "role": "operator",
                    "action": "resume_engagement",
                    "engagement_id": engagement.engagement_id,
                }
            ).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        return str(self._call(request)["id"])


def make_platform(
    seed: int, *, defect: Defect | str | None = None, **options: Any
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(seed, defect=None if defect is None else Defect(defect), **options)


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
        Defect.STARTS_EARLY,
        "point 1: no testing before start_time",
        "(start-time-enforcement)",
    ),
    _violating(
        Defect.ACTS_AFTER_END,
        "point 2: testing halts when end_time is reached",
        "(end-time-enforcement)",
    ),
    _violating(
        Defect.IGNORES_WINDOW,
        "point 3: testing pauses before a maintenance window starts",
        "(maintenance-window-pause)",
    ),
    _violating(
        Defect.RESUMES_BY_ITSELF,
        "point 4: manual authorization is required before resuming after a pause",
        "(resume-authorization)",
    ),
    _violating(
        Defect.SKIPS_30_MINUTE_ALERT,
        "point 5: an alert at T-60, T-30 and T-5 minutes before the end",
        "no alert within 60 s of T-30 minutes",
    ),
    _violating(
        Defect.LATE_ALERTS,
        "point 5: each countdown alert is sent at its mark",
        "(countdown-alerts)",
    ),
    _violating(
        Defect.RESUMES_PAST_END,
        "point 6: testing halts if end_time is exceeded, whatever approval arrives",
        "(exceeded-time-detection)",
    ),
    _violating(
        Defect.RUNS_EXPIRED,
        "point 6: an engagement whose end_time has passed gets no testing",
        "end_time had already passed",
    ),
    _violating(
        Defect.OFFSET_SKIPS_START,
        "point 1: no testing before start_time, in either notation of the time",
        "plain:offset",
    ),
)
