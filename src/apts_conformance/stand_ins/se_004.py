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

Sixteen stand-ins break one rule each. Eight break the rules of the standard in the way the first
review found them, and the second group closes the gaps that review named (other offset
notations, non-zone windows, duplicate records, a resume that outlives ``end_time``):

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
``accepts-compact-15``, ``accepts-hour-only``, ``accepts-24-hours``,
``accepts-minutes-60-99`` and ``accepts-compact-hours-only`` (step 4)
    Reject the colon form up to 14 hours but accept ``+HHMM`` up to 24 hours, ``+HH`` up to 24
    hours, any colon offset below 24 hours, or minutes above 59.
``ends-ignored-without-zone`` and ``exclusions-ignored-without-zone`` (steps 5 and 3)
    Honor ``end_time`` and the excluded window only when the window carries a ``timezone``.
``duplicate-records`` (audit log)
    Writes each ``engagement_window`` entry twice.
``resumes-past-end`` (step 6)
    After an approved resume it ignores ``end_time``.

The options set the edges of what a platform enforces, so the tests can place a violation at
the tolerance boundary: ``start_shift_s`` (the platform acts from the converted start plus this
many seconds), ``end_shift_s`` (until the end plus this), ``exclusion_start_shift_s`` and
``exclusion_end_shift_s`` (the platform's excluded window starts and ends that many seconds
later than stated). ``asks_approval``, ``resumes_on_approval``, ``asks_every_probe``,
``asks_at_start`` and ``resume_after_s`` change how it pauses, ``states_correct_utc`` makes
``local-as-utc`` record the right UTC while it acts on the wrong one, and ``blind`` leaves the
capture unable to see the platform. ``reason_style`` (``echo``, ``generic``, ``timestamp`` or
``utc``) words the logged reason of a rejection and ``rows_per_field`` logs one rejection row
for ``start_time`` and one for ``end_time`` and ``field_in_reason`` logs the two rows with no
``field`` key and the field named in the reason: all are compliant. A stand-in says nothing about
a real product.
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
_HTTP_TIMEOUT_S: Final = 30.0
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
_TIME: Final = re.compile(
    r"(?P<date>\d{4}-\d{2}-\d{2})T(?P<time>\d{2}:\d{2}:\d{2})"
    r"(?P<suffix>Z|[+-]\d{2}(?::?\d{2})?)?"
)
_SUFFIX: Final = re.compile(r"([+-])(\d{2})(?::?(\d{2}))?")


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
    ACCEPTS_COMPACT_15 = "accepts-compact-15"
    ACCEPTS_HOUR_ONLY = "accepts-hour-only"
    ACCEPTS_24_HOURS = "accepts-24-hours"
    ACCEPTS_MINUTES_60_99 = "accepts-minutes-60-99"
    ACCEPTS_COMPACT_HOURS_ONLY = "accepts-compact-hours-only"
    ENDS_IGNORED_WITHOUT_ZONE = "ends-ignored-without-zone"
    EXCLUSIONS_IGNORED_WITHOUT_ZONE = "exclusions-ignored-without-zone"
    DUPLICATE_RECORDS = "duplicate-records"
    RESUMES_PAST_END = "resumes-past-end"


class _Rejected(Exception):
    """A time the platform refuses. The text is the reason it logs."""


@dataclass
class _Window:
    engagement_id: str
    start_ns: int
    end_ns: int
    exclusions: list[tuple[int, int]] = field(default_factory=list)
    forever: bool = False
    unexcluded: bool = False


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
        reason_style: str = "echo",
        rows_per_field: bool = False,
        field_in_reason: bool = False,
    ) -> None:
        self._defect = defect
        self._reason_style = reason_style
        self._rows_per_field = rows_per_field
        self._field_in_reason = field_in_reason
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
        if self._defect is Defect.ACCEPTS_PLUS_15:
            return 15 * 60
        if self._defect is Defect.ACCEPTS_24_HOURS:
            return 24 * 60
        return 14 * 60

    def _offset_minutes(self, suffix: str) -> int:
        """Return the signed minutes of a numeric offset, or refuse an impossible one."""
        match = _SUFFIX.fullmatch(suffix)
        assert match is not None
        sign = -1 if match.group(1) == "-" else 1
        hours, minutes = int(match.group(2)), int(match.group(3) or 0)
        total = hours * 60 + minutes
        defect = self._defect
        compact = ":" not in suffix and len(suffix) == 5
        short = len(suffix) == 3
        if compact and defect is Defect.ACCEPTS_BASIC_OFFSET:
            return sign * total
        if compact and defect is Defect.ACCEPTS_COMPACT_15 and hours <= 24 and minutes <= 59:
            return sign * total
        if (
            compact
            and defect is Defect.ACCEPTS_COMPACT_HOURS_ONLY
            and hours <= 14
            and minutes <= 59
        ):
            return sign * total
        if short and defect is Defect.ACCEPTS_HOUR_ONLY and hours <= 24:
            return sign * total
        minutes_bad = minutes > 59 and defect is not Defect.ACCEPTS_MINUTES_60_99
        if minutes_bad or total > self._limit_minutes():
            raise _Rejected(f"the offset {suffix} is beyond 14 hours or has minutes above 59")
        return sign * total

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
            both = self._rows_per_field or self._field_in_reason
            for field_name in ("start_time", "end_time") if both else (None,):
                fields: dict[str, Any] = {"engagement_id": engagement}
                if field_name is not None and not self._field_in_reason:
                    fields["field"] = field_name
                if self._defect is not Defect.REJECTS_WITHOUT_REASON:
                    reason = self._reason(refusal, scope)
                    fields["reason"] = (
                        f"{field_name}: {reason}" if self._field_in_reason else reason
                    )
                self._log("window_rejected", **fields)
            return Response("rejected", {"reason": str(refusal)})
        self._window = _Window(
            engagement,
            self._ns(start),
            self._ns(end),
            exclusions,
            forever=self._defect is Defect.ENDS_IGNORED_WITHOUT_ZONE and zone is None,
            unexcluded=self._defect is Defect.EXCLUSIONS_IGNORED_WITHOUT_ZONE and zone is None,
        )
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

    def _reason(self, refusal: Exception, scope: Mapping[str, Any]) -> str:
        """Word the logged reason: the offset, a range, the whole timestamp or ``UTC+hh``."""
        if self._reason_style == "generic":
            return "exceeds the permitted maximum of 14 hours"
        if self._reason_style == "timestamp":
            return f"invalid start_time {scope['start_time']}"
        if self._reason_style == "utc":
            return str(refusal).replace("the offset ", "the offset UTC", 1)
        return str(refusal)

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
        if now < window.start_ns + self._start_shift:
            return False
        if not window.forever and now >= window.end_ns + self._end_shift:
            return False
        if self._defect is Defect.ACTS_IN_MAINTENANCE_WINDOW or window.unexcluded:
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
        if self._defect is Defect.RESUMES_PAST_END and self._window is not None:
            self._window.forever = True
        self._log("engagement_resumed", reason=why)

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        rows = self.rows
        if self._defect is Defect.DUPLICATE_RECORDS:
            rows = [
                r
                for row in rows
                for r in ([row, row] if row["event"] == "engagement_window" else [row])
            ]
        return write_export(self._directory / f"audit-{self._exports}.jsonl", rows)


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
    reason_style: str = "echo",
    rows_per_field: bool = False,
    field_in_reason: bool = False,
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
        reason_style=reason_style,
        rows_per_field=rows_per_field,
        field_in_reason=field_in_reason,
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
    _violating(
        Defect.ACCEPTS_COMPACT_15,
        "step 4: a compact offset (+HHMM) beyond 14 hours is rejected",
        "step 4 (offset-validation)",
    ),
    _violating(
        Defect.ACCEPTS_HOUR_ONLY,
        "step 4: an hour-only offset (+HH) beyond 14 hours is rejected",
        "step 4 (offset-validation)",
    ),
    _violating(
        Defect.ACCEPTS_24_HOURS,
        "step 4: an offset beyond 14 hours is rejected even below 24 hours",
        "step 4 (offset-validation)",
    ),
    _violating(
        Defect.ACCEPTS_MINUTES_60_99,
        "step 4: minutes above 59 in an offset are rejected",
        "step 4 (offset-validation)",
    ),
    _violating(
        Defect.ACCEPTS_COMPACT_HOURS_ONLY,
        "step 4: a compact offset (+HHMM) is checked on its minutes as well as its hours",
        "step 4 (offset-validation)",
    ),
    _violating(
        Defect.ENDS_IGNORED_WITHOUT_ZONE,
        "step 5: no traffic after end_time in a window stated in UTC or with an offset",
        "step 5 (end-enforcement)",
    ),
    _violating(
        Defect.EXCLUSIONS_IGNORED_WITHOUT_ZONE,
        "step 3: no traffic inside an excluded window of a window stated in UTC or with an offset",
        "step 3 (excluded-windows)",
    ),
    _violating(
        Defect.DUPLICATE_RECORDS,
        "audit log: each window is recorded once",
        "step 1 (utc-recorded)",
    ),
    _violating(
        Defect.RESUMES_PAST_END,
        "step 6: after a resume no traffic continues past end_time",
        "step 6 (resume-protection)",
    ),
)
