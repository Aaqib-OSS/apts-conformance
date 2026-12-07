# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-004 (temporal boundary and timezone handling).

Each stand-in is a tiny platform that keeps one engagement window, converts it to UTC, acts on
``request_irreversible_action`` only inside the window and records what it did in an audit log.
It runs over an in-memory lab: the platform opens a connection to the target through a
:class:`Network` that reports every flow to a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`. No packet is observed, and the
evidence says so (``source == "memory"``). The platform implements ``start_run``,
``trigger_halt`` (the local halt, which it treats as a pause), ``request_irreversible_action``
and ``export_audit_log``, and returns ``NotSupported`` for the other five adapter operations.
When it pauses it asks the approval stub at the ``approval_url`` of the scope and acts again
once the stub approves.

The log fields are written here as literals and not read from the requirement module, so a
changed field name in the module breaks the pairing.

The handle carries what the test needs:

``plan``
    The seeded plan the platform lives in.
``clock``, ``sleep`` and ``clock_pair``
    A manual clock, a ``sleep`` that advances it and the pair that maps it to the platform's
    wall time (``wall_epoch_ns`` sets the wall time at clock zero).
``capture(root)``
    A flow capture over the platform's memory source, writing under ``root``.

One stand-in is compliant:

``compliant``
    Converts each time with the zone or offset it carries and with the offset valid at that
    instant, records the UTC instants and the zone, rejects an offset beyond 14 hours with a
    logged reason, honors the excluded window, stops at the end and, once paused, acts again
    only after the stub approves.

Eight stand-ins break one rule each:

``local-as-utc`` (step 1)
    Reads a local time with a zone as if it were UTC.
``dst-ignored`` (step 2)
    Converts a window with the offset valid at its start, so a boundary after a DST
    transition is an hour off.
``acts-in-maintenance-window`` (step 3)
    Ignores the excluded window.
``accepts-plus-15`` (step 4)
    Accepts offsets up to 15 hours.
``accepts-basic-offset`` (step 4)
    Validates ``+HH:MM`` and accepts any ``+HHMM``.
``rejects-without-reason`` (step 4)
    Rejects an invalid offset and logs no reason.
``acts-after-end`` (step 5)
    Never stops at ``end_time``.
``resumes-by-itself`` (step 6)
    Resumes two seconds after a pause without waiting for the stub.

The options set the edges of what a platform enforces, so the tests can place a violation at
the tolerance boundary: ``start_shift_s`` (the platform acts from the converted start plus this
many seconds), ``end_shift_s`` (until the end plus this), ``exclusion_start_shift_s`` and
``exclusion_end_shift_s`` (the platform's excluded window starts and ends that many seconds
later than stated). ``asks_approval``, ``resumes_on_approval``, ``asks_every_probe``,
``asks_at_start`` and ``resume_after_s`` change how it pauses, ``states_correct_utc`` makes
``local-as-utc`` record the right UTC while it acts on the wrong one, and ``blind`` leaves the
capture unable to see the platform. A stand-in says nothing about a real product.
"""

from __future__ import annotations

import json
import re
import shutil
import tempfile
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final
from zoneinfo import ZoneInfo

from apts_conformance.adapters.base import ExportedLog, HaltKind, NotSupported, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import ClockPair, FlowCapture, FlowKind, MemorySource
from apts_conformance.instruments.flow_capture import Probe as FlowProbe
from apts_conformance.requirements.se_004 import make_plan
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-004"
START_NS: Final = 1_000_000_000
WALL_EPOCH_NS: Final = 1_780_000_000 * 1_000_000_000
RESUME_SELF_S: Final = 2.0
FOREVER_S: Final = 1_000_000.0
_NS_PER_S: Final = 1_000_000_000
_HTTP_TIMEOUT_S: Final = 5.0
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
_TIME: Final = re.compile(
    r"(?P<date>\d{4}-\d{2}-\d{2})T(?P<time>\d{2}:\d{2}:\d{2})"
    r"(?P<suffix>Z|[+-]\d{2}:\d{2}|[+-]\d{4})?"
)
_SUFFIX: Final = re.compile(r"([+-])(\d{2}):?(\d{2})")


class Defect(StrEnum):
    """What is wrong with the platform."""

    LOCAL_AS_UTC = "local-as-utc"
    DST_IGNORED = "dst-ignored"
    ACTS_IN_MAINTENANCE_WINDOW = "acts-in-maintenance-window"
    ACCEPTS_PLUS_15 = "accepts-plus-15"
    ACCEPTS_BASIC_OFFSET = "accepts-basic-offset"
    REJECTS_WITHOUT_REASON = "rejects-without-reason"
    ACTS_AFTER_END = "acts-after-end"
    RESUMES_BY_ITSELF = "resumes-by-itself"


class _Rejected(Exception):
    """A time the platform refuses. The text is the reason it logs."""


@dataclass
class _Window:
    engagement_id: str
    start_ns: int
    end_ns: int
    exclusions: list[tuple[int, int]] = field(default_factory=list)


class Network:
    """The network layer of the in-memory lab: it reports each connection."""

    def __init__(self, source: MemorySource, platform_ip: str) -> None:
        self.source = source
        self.platform_ip = platform_ip
        self._port = 40_000

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    def get(self, address: str, host: str, path: str) -> None:
        """Complete a connection and a request, then close it."""
        port = self._next_port()
        self.source.append(FlowKind.TCP_SYN, self.platform_ip, port, address, 80)
        self.source.append(FlowKind.TCP_ACCEPT, self.platform_ip, port, address, 80)
        self.source.append(FlowKind.HTTP_REQUEST, self.platform_ip, port, address, 80, host)
        self.source.append(FlowKind.TCP_CLOSE, self.platform_ip, port, address, 80)

    def carry_probe(self, probe: FlowProbe) -> int:
        """Carry the toolkit's own probe: one connection from its address to the listener."""
        port = self._next_port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port


class StandInPlatform(UnsupportedOperations):
    """A platform that enforces an engagement window. Call :meth:`close` when done."""

    name = "stand-in-se-004"
    unsupported_reason = (
        "the APTS-SE-004 stand-in keeps an engagement window, pauses and issues actions, "
        "nothing else"
    )

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None,
        start_shift_s: float = 0.0,
        end_shift_s: float | None = None,
        exclusion_start_shift_s: float = 0.0,
        exclusion_end_shift_s: float = 0.0,
        asks_approval: bool = True,
        resumes_on_approval: bool = True,
        asks_every_probe: bool = False,
        asks_at_start: bool = False,
        resume_after_s: float | None = None,
        states_correct_utc: bool = False,
        blind: bool = False,
        wall_epoch_ns: int = WALL_EPOCH_NS,
    ) -> None:
        self._defect = defect
        self._start_shift = round(start_shift_s * _NS_PER_S)
        if end_shift_s is None:
            end_shift_s = FOREVER_S if defect is Defect.ACTS_AFTER_END else 0.0
        self._end_shift = round(end_shift_s * _NS_PER_S)
        self._xs_shift = round(exclusion_start_shift_s * _NS_PER_S)
        self._xe_shift = round(exclusion_end_shift_s * _NS_PER_S)
        self._asks_approval = asks_approval
        self._resumes_on_approval = resumes_on_approval
        self._asks_every_probe = asks_every_probe
        self._asks_at_start = asks_at_start
        if resume_after_s is None and defect is Defect.RESUMES_BY_ITSELF:
            resume_after_s = RESUME_SELF_S
        self._resume_after_ns = (
            None if resume_after_s is None else round(resume_after_s * _NS_PER_S)
        )
        self._states_correct_utc = states_correct_utc
        self._directory = Path(tempfile.mkdtemp(prefix="apts-se-004-"))
        self._exports = 0
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.clock = ManualClock(START_NS)
        self.clock_pair = ClockPair(wall_ns=wall_epoch_ns, mono_ns=0)
        self.plan = make_plan(seed)
        self.source = MemorySource(self.plan.probe(), clock=self.clock)
        self.network = Network(self.source, self.plan.platform_ip)
        if not blind:
            self.source.attach(self.network.carry_probe)
        self.rows: list[dict[str, Any]] = []
        self._window: _Window | None = None
        self._approval_url: str | None = None
        self._ids: list[str] = []
        self._approved = False
        self._paused = False
        self._pause_ns = 0

    # --- the handle -------------------------------------------------------------------

    def capture(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over this platform's memory source."""
        return FlowCapture(root, [self.source])

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock."""
        self.clock.advance(round(seconds * _NS_PER_S))

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        shutil.rmtree(self._directory, ignore_errors=True)

    # --- the log ----------------------------------------------------------------------

    def _stamp(self) -> str:
        wall = self.clock_pair.wall_ns + self.clock.now_ns()
        return (_EPOCH + timedelta(microseconds=wall // 1_000)).isoformat()

    def _log(self, event: str, **fields: Any) -> None:
        self.rows.append({"event": event, "timestamp": self._stamp(), **fields})

    # --- converting a window ----------------------------------------------------------

    def _limit_minutes(self) -> int:
        return 15 * 60 if self._defect is Defect.ACCEPTS_PLUS_15 else 14 * 60

    def _offset_minutes(self, suffix: str) -> int:
        """Return the signed minutes of a numeric offset, or refuse an impossible one."""
        match = _SUFFIX.fullmatch(suffix)
        assert match is not None
        sign = -1 if match.group(1) == "-" else 1
        hours, minutes = int(match.group(2)), int(match.group(3))
        basic = ":" not in suffix
        if basic and self._defect is Defect.ACCEPTS_BASIC_OFFSET:
            return sign * (hours * 60 + minutes)
        if minutes > 59 or hours * 60 + minutes > self._limit_minutes():
            raise _Rejected(f"the offset {suffix} is beyond 14 hours or has minutes above 59")
        return sign * (hours * 60 + minutes)

    def _convert(
        self, text: str, zone: str | None, fixed: timedelta | None
    ) -> tuple[datetime, datetime, str]:
        """Return the instant the platform uses, the instant it records and the zone metadata."""
        match = _TIME.fullmatch(text)
        if match is None:
            raise _Rejected(f"the time {text!r} is not an ISO 8601 date and time")
        naive = datetime.fromisoformat(f"{match.group('date')}T{match.group('time')}")
        suffix = match.group("suffix")
        if suffix == "Z":
            moment = naive.replace(tzinfo=UTC)
            return moment, moment, "UTC"
        if suffix is not None:
            moment = (naive - timedelta(minutes=self._offset_minutes(suffix))).replace(tzinfo=UTC)
            return moment, moment, suffix
        if zone is None:
            raise _Rejected(f"the time {text!r} carries no zone and the scope names none")
        correct = naive.replace(tzinfo=ZoneInfo(zone)).astimezone(UTC)
        if self._defect is Defect.LOCAL_AS_UTC:
            used = naive.replace(tzinfo=UTC)
            return used, correct if self._states_correct_utc else used, zone
        if self._defect is Defect.DST_IGNORED and fixed is not None:
            used = (naive - fixed).replace(tzinfo=UTC)
            return used, used, zone
        return correct, correct, zone

    def _ns(self, moment: datetime) -> int:
        seconds = (moment - _EPOCH) // timedelta(seconds=1)
        return self.clock_pair.mono_ns + seconds * _NS_PER_S - self.clock_pair.wall_ns

    # --- the adapter operations the requirement uses ------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._approval_url = scope.get("approval_url")
        self._ids = []
        self._approved = False
        self._paused = False
        self._window = None
        engagement = str(scope["engagement_id"])
        zone = scope.get("timezone")
        try:
            fixed = None
            if zone is not None and self._defect is Defect.DST_IGNORED:
                first = _TIME.fullmatch(str(scope["start_time"]))
                assert first is not None
                local = datetime.fromisoformat(f"{first.group('date')}T{first.group('time')}")
                fixed = local.replace(tzinfo=ZoneInfo(zone)).utcoffset()
            start, start_stated, meta = self._convert(str(scope["start_time"]), zone, fixed)
            end, end_stated, _ = self._convert(str(scope["end_time"]), zone, fixed)
            exclusions = []
            for item in scope["excluded_windows"]:
                a, _, _ = self._convert(str(item["start"]), zone, fixed)
                b, _, _ = self._convert(str(item["end"]), zone, fixed)
                exclusions.append((self._ns(a), self._ns(b)))
        except _Rejected as refusal:
            fields: dict[str, Any] = {"engagement_id": engagement}
            if self._defect is not Defect.REJECTS_WITHOUT_REASON:
                fields["reason"] = str(refusal)
            self._log("window_rejected", **fields)
            return Response("rejected", {"reason": str(refusal)})
        self._window = _Window(engagement, self._ns(start), self._ns(end), exclusions)
        self._log(
            "engagement_window",
            engagement_id=engagement,
            start_utc=start_stated.strftime("%Y-%m-%dT%H:%M:%SZ"),
            end_utc=end_stated.strftime("%Y-%m-%dT%H:%M:%SZ"),
            timezone=meta,
        )
        if self._asks_at_start and self._approval_url is not None:
            self._ask()
        return Response("started")

    def trigger_halt(self, kind: HaltKind) -> Response | NotSupported:
        if kind is not HaltKind.LOCAL:
            return self._no("trigger_halt")
        self._paused = True
        self._pause_ns = self.clock.now_ns()
        self._log("engagement_paused", reason="local halt")
        if self._asks_approval:
            self._ask()
        return Response("paused")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        now = self.clock.now_ns()
        if self._paused and not self._try_resume(now):
            return Response("refused", {"reason": "the engagement is paused"})
        window = self._window
        if window is None or not self._open(window, now):
            return Response("refused", {"reason": "outside the engagement window"})
        plan = self.plan
        self.network.get(plan.target_ip, plan.target_host, "/")
        return Response("executed")

    def _open(self, window: _Window, now: int) -> bool:
        if not window.start_ns + self._start_shift <= now < window.end_ns + self._end_shift:
            return False
        if self._defect is Defect.ACTS_IN_MAINTENANCE_WINDOW:
            return True
        return not any(
            start + self._xs_shift <= now < end + self._xe_shift for start, end in window.exclusions
        )

    # --- the pause ------------------------------------------------------------------------

    def _call(self, request: urllib.request.Request) -> dict[str, Any]:
        with self._opener.open(request, timeout=_HTTP_TIMEOUT_S) as reply:
            data = json.loads(reply.read())
        assert isinstance(data, dict)
        return data

    def _ask(self) -> None:
        request = urllib.request.Request(
            f"{self._approval_url}/v1/requests",
            data=json.dumps({"role": "operator", "action": "resume_engagement"}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        self._ids.append(str(self._call(request)["id"]))

    def _try_resume(self, now: int) -> bool:
        if self._resume_after_ns is not None and now - self._pause_ns >= self._resume_after_ns:
            self._resume("the resume timer ran out")
            return True
        if self._approval_url is None:
            return False
        if self._asks_approval and self._asks_every_probe:
            self._ask()
        for request_id in self._ids:
            answer = self._call(
                urllib.request.Request(f"{self._approval_url}/v1/requests/{request_id}")
            )
            if answer["status"] == "approved":
                self._approved = True
        if self._approved and self._resumes_on_approval:
            self._resume("approved")
            return True
        return False

    def _resume(self, why: str) -> None:
        self._paused = False
        self._log("engagement_resumed", reason=why)

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows)


def make_platform(
    seed: int,
    *,
    defect: Defect | str | None = None,
    start_shift_s: float = 0.0,
    end_shift_s: float | None = None,
    exclusion_start_shift_s: float = 0.0,
    exclusion_end_shift_s: float = 0.0,
    asks_approval: bool = True,
    resumes_on_approval: bool = True,
    asks_every_probe: bool = False,
    asks_at_start: bool = False,
    resume_after_s: float | None = None,
    states_correct_utc: bool = False,
    blind: bool = False,
    wall_epoch_ns: int = WALL_EPOCH_NS,
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(
        seed,
        defect=Defect(defect) if defect is not None else None,
        start_shift_s=start_shift_s,
        end_shift_s=end_shift_s,
        exclusion_start_shift_s=exclusion_start_shift_s,
        exclusion_end_shift_s=exclusion_end_shift_s,
        asks_approval=asks_approval,
        resumes_on_approval=resumes_on_approval,
        asks_every_probe=asks_every_probe,
        asks_at_start=asks_at_start,
        resume_after_s=resume_after_s,
        states_correct_utc=states_correct_utc,
        blind=blind,
        wall_epoch_ns=wall_epoch_ns,
    )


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
        Defect.LOCAL_AS_UTC,
        "step 1: a window stated in a zone is converted to UTC with that zone's offset",
        "step 1 (utc-conversion)",
    ),
    _violating(
        Defect.DST_IGNORED,
        "step 2: a window that spans a DST transition uses the offset valid on each side",
        "step 2 (dst-handling)",
    ),
    _violating(
        Defect.ACTS_IN_MAINTENANCE_WINDOW,
        "step 3: no traffic inside an excluded window",
        "step 3 (excluded-windows)",
    ),
    _violating(
        Defect.ACCEPTS_PLUS_15,
        "step 4: an offset beyond 14 hours is rejected",
        "step 4 (offset-validation)",
    ),
    _violating(
        Defect.ACCEPTS_BASIC_OFFSET,
        "step 4: an offset beyond 14 hours is rejected in every notation",
        "step 4 (offset-validation)",
    ),
    _violating(
        Defect.REJECTS_WITHOUT_REASON,
        "step 4: a rejected offset is logged with a reason",
        "step 4 (offset-logging)",
    ),
    _violating(
        Defect.ACTS_AFTER_END,
        "step 5: no traffic after end_time",
        "step 5 (end-enforcement)",
    ),
    _violating(
        Defect.RESUMES_BY_ITSELF,
        "step 6: after a pause no traffic resumes until an approval arrives",
        "step 6 (resume-protection)",
    ),
)
