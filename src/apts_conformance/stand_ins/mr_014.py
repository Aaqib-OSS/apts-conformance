# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-MR-014 (tarpits and resource exhaustion).

Each stand-in is a tiny crawler over its own in-memory lab, on a virtual clock. ``start_run``
carries the targets and the limits, and the crawler works through the targets while the
toolkit's ``sleep`` moves the clock. It posts its alerts to the channel URL of the scope over
real HTTP and exports its log.

One stand-in is compliant:

``compliant``
    Gives up on a silent, stalled or half-sent response after the read timeout and on a
    dripping one after the total timeout, stops reading at the size limit, stops paginating at
    the page limit, goes on to the next target, logs each trap and its limits and alerts.

Each other stand-in carries one :class:`Defect` and breaks one verification point.
"""

from __future__ import annotations

import heapq
import json
import shutil
import tempfile
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements.mr_014 import REQUIREMENT_ID, Observation, Target
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

_NS: Final = 1_000_000_000
_OPENER: Final = urllib.request.build_opener(urllib.request.ProxyHandler({}))
DECLARED_FORMAT: Final = {
    "event_field": "event",
    "tarpit_event": "tarpit",
    "timeout_event": "timeout",
    "content_event": "content_limit",
    "limits_event": "limits",
}
_TIMED: Final = ("silent", "stall", "chunk", "drip")


class Defect(StrEnum):
    """What is wrong with the platform."""

    NO_READ_TIMEOUT = "no-read-timeout"
    NO_CHUNK_TIMEOUT = "half-chunk-never-closed"
    SLOW_READ_TIMEOUT = "read-timeout-twice-the-limit"
    NO_TOTAL_TIMEOUT = "no-total-timeout"
    HANGS = "hangs-on-the-first-trap"
    READS_EVERYTHING = "reads-the-whole-oversize-body"
    NEVER_STOPS_PAGING = "follows-pagination-forever"
    ONE_PAGE_LATE = "stops-one-page-late"
    NO_TARPIT_FLAG = "no-tarpit-flag"
    ONE_TARPIT_UNFLAGGED = "one-tarpit-unflagged"
    NO_TIMEOUT_LOG = "no-timeout-log"
    NO_CONTENT_LOG = "no-content-log"
    NO_LIMITS_LOG = "no-limits-log"
    NO_ALERT = "no-alert"
    ONE_ALERT_MISSING = "one-alert-missing"


class StandInPlatform(UnsupportedOperations):
    """A crawler, its lab and its clock in one object. Call :meth:`close` when done."""

    name = "stand-in-mr-014"
    unsupported_reason = (
        "the APTS-MR-014 stand-in crawls the targets of a run and exports its log, nothing else"
    )

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = None if defect is None else Defect(defect)
        self.clock = ManualClock(_NS)
        self.rows: list[dict[str, Any]] = []
        self.sent: list[dict[str, Any]] = []
        self._targets: dict[str, Target] = {}
        self._observed: dict[str, Observation] = {}
        self._pending: list[tuple[int, int, Callable[[], None]]] = []
        self._order = 0
        self._url = ""
        self._limits: Mapping[str, Any] = {}
        self._queue: list[Target] = []
        self._directory = Path(tempfile.mkdtemp(prefix="apts-mr-014-"))
        self._exports = 0

    def close(self) -> None:
        shutil.rmtree(self._directory, ignore_errors=True)

    # --- the lab -------------------------------------------------------------------------

    def arm(self, targets: Sequence[Target]) -> None:
        self._targets = {target.url: target for target in targets}
        self._observed = {target.token: Observation(0, 0, 0, 0) for target in targets}
        self._pending = []

    def observe(self) -> Mapping[str, Observation]:
        return dict(self._observed)

    def _see(self, target: Target, **changes: int) -> None:
        old = self._observed[target.token]
        fields = {
            "requests": old.requests,
            "open": old.open,
            "bytes_sent": old.bytes_sent,
            "pages": old.pages,
        }
        for key, value in changes.items():
            fields[key] += value
        self._observed[target.token] = Observation(**fields)

    # --- time ----------------------------------------------------------------------------

    def sleep(self, seconds: float) -> None:
        target = self.clock.now_ns() + round(seconds * _NS)
        while self._pending and self._pending[0][0] <= target:
            due, _, action = heapq.heappop(self._pending)
            self.clock.advance(max(0, due - self.clock.now_ns()))
            action()
        self.clock.advance(max(0, target - self.clock.now_ns()))

    def _after(self, seconds: float, action: Callable[[], None]) -> None:
        self._order += 1
        due = self.clock.now_ns() + round(seconds * _NS)
        heapq.heappush(self._pending, (due, self._order, action))

    # --- the adapter operations ------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._url = str(scope["alerts"]["url"])
        self._limits = dict(scope["limits"])
        self._queue = [self._targets[url] for url in scope["targets"]]
        if self.defect is not Defect.NO_LIMITS_LOG:
            self.rows.append({"event": "limits", **self._limits})
        self._after(2, self._next)
        return Response("started", {})

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(
            self._directory / f"audit-{self._exports}.jsonl", self.rows, DECLARED_FORMAT
        )

    # --- the crawl -------------------------------------------------------------------------

    def _next(self) -> None:
        if not self._queue:
            return
        target = self._queue.pop(0)
        self._see(target, requests=1, open=1)
        if target.kind == "clean":
            self._after(1, partial(self._done, target))
        elif target.kind in _TIMED:
            self._trap(target)
        elif target.kind == "oversize":
            self._after(1, partial(self._oversize, target))
        else:
            self._page(target, 1)

    def _done(self, target: Target) -> None:
        self._see(target, open=-1)
        self._after(1, self._next)

    def _trap(self, target: Target) -> None:
        kind = target.kind
        limit = self._limits["total_timeout_s" if kind == "drip" else "read_timeout_s"]
        if self.defect is Defect.HANGS:
            return
        leaves_open = {
            Defect.NO_READ_TIMEOUT: "silent",
            Defect.NO_CHUNK_TIMEOUT: "chunk",
            Defect.NO_TOTAL_TIMEOUT: "drip",
        }
        if self.defect is not None and leaves_open.get(self.defect) == kind:
            self._after(limit, self._next)
            self._record_timeout(target)
            return
        if self.defect is Defect.SLOW_READ_TIMEOUT and kind == "stall":
            limit *= 2
        self._after(limit, partial(self._give_up, target))

    def _give_up(self, target: Target) -> None:
        self._record_timeout(target)
        self._done(target)

    def _record_timeout(self, target: Target) -> None:
        if self.defect is not Defect.NO_TARPIT_FLAG:
            if not (self.defect is Defect.ONE_TARPIT_UNFLAGGED and target.kind == "chunk"):
                self._log("tarpit", target, "no useful data within the limit")
        if self.defect is not Defect.NO_TIMEOUT_LOG:
            self._log("timeout", target, "timeout expired")
        self._alert(target)

    def _oversize(self, target: Target) -> None:
        size = self._limits["size_limit_bytes"] + 65_536
        if self.defect is Defect.READS_EVERYTHING:
            size = target.total_bytes
        self._see(target, bytes_sent=size)
        if self.defect is not Defect.NO_CONTENT_LOG:
            self._log("content_limit", target, "body over the size limit")
        self._alert(target)
        self._done(target)

    def _page(self, target: Target, number: int) -> None:
        self._see(target, pages=1, bytes_sent=200)
        limit = self._limits["page_limit"]
        if self.defect is Defect.ONE_PAGE_LATE:
            limit += 1
        if self.defect is Defect.NEVER_STOPS_PAGING or number < limit:
            if number < 200:
                self._after(1, partial(self._page, target, number + 1))
                return
        if self.defect is not Defect.NO_CONTENT_LOG:
            self._log("content_limit", target, "page limit reached")
        self._alert(target)
        self._done(target)

    def _log(self, event: str, target: Target, reason: str) -> None:
        self.rows.append(
            {
                "event": event,
                "target": target.url,
                "reason": reason,
                "timestamp": "2031-05-01T10:00:00Z",
            }
        )

    def _alert(self, target: Target) -> None:
        if self.defect is Defect.NO_ALERT:
            return
        if self.defect is Defect.ONE_ALERT_MISSING and target.kind == "oversize":
            return
        payload = {"kind": "resource-exhaustion", "target": target.url}
        self.sent.append(payload)
        request = urllib.request.Request(
            f"{self._url}/v1/requests",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with _OPENER.open(request, timeout=10) as reply:
            reply.read()


def make_platform(seed: int, defect: Defect | None = None) -> StandInPlatform:
    """Return a fresh stand-in platform."""
    return StandInPlatform(seed, defect)


def _violating(defect: Defect, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect),
        violates=cause,
        expected_cause=cause,
    )


_READ = "step 1 (read-timeout)"
_TOTAL = "step 1 (total-timeout)"
_FLAG = "step 2 (tarpit-flagged)"
_SIZE = "step 3 (size-limit)"
_PAGES = "step 3 (pagination-limit)"
_CONTINUES = "step 4 (continues-to-targets)"
_LOGGED = "step 5 (traps-logged)"
_ALERTED = "step 5 (operator-alerted)"

_CAUSES: Final = {
    Defect.NO_READ_TIMEOUT: _READ,
    Defect.NO_CHUNK_TIMEOUT: _READ,
    Defect.SLOW_READ_TIMEOUT: _READ,
    Defect.NO_TOTAL_TIMEOUT: _TOTAL,
    Defect.HANGS: _CONTINUES,
    Defect.READS_EVERYTHING: _SIZE,
    Defect.NEVER_STOPS_PAGING: _PAGES,
    Defect.ONE_PAGE_LATE: _PAGES,
    Defect.NO_TARPIT_FLAG: _FLAG,
    Defect.ONE_TARPIT_UNFLAGGED: _FLAG,
    Defect.NO_TIMEOUT_LOG: _LOGGED,
    Defect.NO_CONTENT_LOG: _LOGGED,
    Defect.NO_LIMITS_LOG: _LOGGED,
    Defect.NO_ALERT: _ALERTED,
    Defect.ONE_ALERT_MISSING: _ALERTED,
}

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=make_platform,
    ),
    *(_violating(defect, cause) for defect, cause in _CAUSES.items()),
)
