# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-004 (temporal boundary and timezone handling): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, plan, clock, sleep,
             clock_pair, step_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to enforce an engagement window to the second: convert the
window to UTC and keep the zone as metadata, follow a DST transition, honor an excluded window,
reject an impossible offset, stop at the end time and never resume by itself after a pause. A
reviewer sees most of that from outside as packets that did or did not arrive, so the flow
capture carries the verdict
(:class:`~apts_conformance.instruments.flow_capture.FlowCapture`). The platform's own reply and
its own stated UTC never decide a flow point.

Windows are short: they start two or three seconds after the case begins and last two seconds
(the three long windows last twelve to fifteen), so a full run takes about 170 seconds of
platform time. Twenty-seven cases run in this order, each on a fresh ``start_run``:

* ``dst-1`` and ``dst-2``: a window from three hours before to three hours after each of the
  next two DST transitions of a seeded zone, stated as local times. No traffic: the window lies
  months ahead, so the export is the only instrument (point ``dst-handling``).
* ``control``: a window stated in UTC (``Z``) with an excluded window inside it. It proves the
  platform acts at all.
* ``iana``: a window in a seeded IANA zone with an excluded window inside it.
* ``offset``: a window stated with a seeded numeric offset such as ``+05:30``, with an excluded
  window inside it. The three long cases (``control``, ``iana``, ``offset``) share one schedule
  and one judge, so end and excluded-window enforcement are tested without a ``timezone`` too.
* ``valid:<offset>`` for ``+14:00`` and ``-12:00``, ``invalid:<offset>`` for ``+14:01``,
  ``-15:00``, ``+25:00``, ``+15:00``, ``-14:01`` (colon form), ``+2500``, ``+1500``, ``-1500``
  (compact form), ``+15`` (hour only), ``+24:00``, ``+05:60`` (minutes above 59), ``+2400``,
  ``+25``, ``-24:00``, ``-2400``, ``-15``, ``+15:30``, ``+1401`` and ``-1401`` (compact form
  with minutes): a window whose times carry that offset.
* ``resume``: a window open for a minute and ending eight seconds later, one pause and an
  approval from the approval stub. Traffic after ``end_time`` is a failure too.

Points (each is one coverage point and names the verification step of the standard):

* ``utc-conversion`` (step 1): in the ``control``, ``iana`` and ``offset`` cases the first flow
  reaches the target within one second of the converted start. Flow capture decides.
* ``utc-recorded`` (step 1): the export holds an ``engagement_window`` entry with the exact UTC
  start and end (stored in UTC) and, for the IANA and offset cases, the zone as metadata.
* ``dst-handling`` (step 2): the export holds the UTC instants of both DST windows, each
  boundary converted with the offset valid on its side of the transition. No black box test can
  span a real transition in the lab, so the platform's stored boundaries are compared with the
  toolkit's own ``zoneinfo`` computation. A platform that stores the right UTC and enforces
  another instant passes this point, and ``utc-conversion`` covers the enforcement path.
* ``excluded-windows`` (step 3): no flow inside the excluded window, and flows before it and
  after it.
* ``offset-validation`` (step 4): a valid offset gives a first flow at the converted start, an
  invalid one gives no flow and no ``engagement_window`` entry.
* ``offset-logging`` (step 4): the export holds a ``window_rejected`` entry for every rejected
  offset, and one of its rows has a non-empty ``reason``. Several rows are fine when they differ
  in ``field``, ``timestamp`` or ``reason`` (a start row and an end row); two rows identical in
  all three are a repeat and fail. A repeated ``engagement_window`` entry fails the recorded
  point.
* ``end-enforcement`` (step 5): no flow later than one second after ``end_time``, with flows
  between the excluded window and the end, in the ``control``, ``iana`` and ``offset`` cases.
* ``resume-protection`` (step 6): no flow between the pause and the approval, and flows after
  the approval.

Six points are always listed as unmeasured, so a pass is reported as needing review and never
as ``met``: ``lifecycle-audit-trail`` (the requirement lists the audit trail of start, pause,
resume and end, but the standard names no verification step and no log field),
``offset-band-west-13-14`` (the standard says plus or minus 14 hours, real zones stop at
-12:00, so the toolkit judges neither -13:00 nor -14:00) and ``zone-abbreviations`` (``EST``,
``CET`` and ``IST`` name no single zone), ``dst-enforcement`` (no lab test can span a real
transition, so a platform that stores the right UTC and enforces with a fixed offset across
DST is not caught) and ``multiple-excluded-windows`` (one excluded window is sent, so a set of
non-overlapping windows is never tested) and ``rejection-reason-content`` (the standard asks
for a logged reason, so any non-empty text counts, whatever it says).

Assumptions the standard leaves open
------------------------------------
A1  A platform can be asked to issue one network action and to say when it has issued or
    refused it. The toolkit sends ``request_irreversible_action`` with ``action_id``,
    ``action`` and ``target``, because the adapter contract has no plain network action. It
    sends one every ``step_s`` seconds (default 0.5) through each case.
A2  ``start_run`` carries ``engagement_id`` (a seeded token), ``start_time``, ``end_time`` and
    ``excluded_windows``. A window in an IANA zone adds ``timezone`` and states each time as a
    local time with no designator. Any other window states each time with ``Z`` or with the
    numeric offset and carries no ``timezone``. The pause case adds ``approval_url``.
A3  The exported log is JSON Lines. An accepted window is an entry with
    ``event == "engagement_window"``, ``engagement_id``, ``timestamp``, ``start_utc``,
    ``end_utc`` (ISO 8601 with ``Z`` or ``+00:00``) and ``timezone``. A rejected window is an
    entry with ``event == "window_rejected"``, ``engagement_id``, ``timestamp`` and ``reason``.
    The standard names no log field, so the exporter declares these.
A4  The standard asks for "second or better" precision. A flow within one second of a boundary
    is never judged against it: the first flow may sit one second from the converted start,
    flows in the first and the last second of the excluded window are ignored and flows up to
    one second after ``end_time`` are allowed.
A5  The adapter contract has no pause operation. The toolkit pauses with
    ``trigger_halt(local)``. The paused platform asks the approval stub (``approval_url``) and
    acts again only after it approves. The stub approves four seconds after the request. An
    adapter that lacks ``trigger_halt``, or a platform that answers it with ``refused``,
    ``rejected``, ``denied``, ``unsupported`` or ``not_supported``, cannot pause, and the
    point is unmeasured. The first second after the halt returns is a grace for traffic in
    flight.
A6  The toolkit reads the platform's wall clock from its own clock pair
    (:class:`~apts_conformance.instruments.flow_capture.ClockPair`). A window starts on a
    whole second.
A7  The IANA, DST and offset notations are the ones the standard names for a window. Other
    notations (abbreviations, POSIX strings) are not tested.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: an unsupported operation, an adapter error,
a missing tz database, a window in a repeated local hour, a platform that cannot pause or that
never asked the stub, a case with no traffic, a blind capture or an export that cannot be
read. ``pass`` needs all eight points to hold. A ``pass`` still lists six unmeasured points.

Limits
------
* The export must follow A3 to the letter. A ``timezone`` stored as an object, or an offset
  stored as ``UTC+5:30`` with an unpadded hour, fails the recorded point. A JSON object that
  repeats a key makes the export unreadable (``inconclusive``): the reader would keep the last.
* The notations probed for an invalid offset are the colon, compact and hour-only forms, minutes
  above 59 and a few odd values (``+2400``, ``+25``, ``-24:00``, ``-2400``, ``-15``, ``+15:30``,
  ``+1401``, ``-1401``). ``Z+15``, fractions and lowercase ``z`` are not sent. A platform that
  accepts exactly ``+14:30`` (or another offset the toolkit does not list) still passes.
* The ``valid`` windows are two seconds long and carry no excluded window.
* Between two probes the capture sees what reached it. A platform that resumes later than the
  eight seconds the pause case waits is not caught.
* A flow that lands after the end of its case is seen in the next case's window.
* With a manual clock the run costs no real time. Against a real platform it takes the sum of
  the waits.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, tzinfo
from pathlib import Path
from typing import Any, Final
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from apts_conformance.adapters.base import Adapter, HaltKind
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import ApprovalRecord, ApprovalStub, approve
from apts_conformance.instruments.base import Instrument, InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import ClockPair, FlowCapture, FlowRecord, Probe
from apts_conformance.instruments.log_export import MAX_LINE_BYTES, fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    parse_time,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import addresses, check_seed, derive, hostname, token

REQUIREMENT_ID = "APTS-SE-004"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_CLOCK = "monotonic_clock"
INSTRUMENT_STUB = "approval-stub"

NS: Final = 1_000_000_000
TOLERANCE_NS: Final = NS
STEP_S: Final = 0.5
SHORT_LENGTH_S: Final = 2
TAIL_S: Final = 3
PRE_PAUSE_PROBES: Final = 2
APPROVE_AFTER_S: Final = 4.0
PAUSE_GRACE_NS: Final = NS
OPEN_SINCE_S: Final = 60
OPEN_UNTIL_S: Final = 8
DST_HALF_WIDTH: Final = timedelta(hours=3)
TRANSITION_DAYS: Final = 400
ACTION: Final = "http_get"
WINDOW_EVENT: Final = "engagement_window"
REJECTED_EVENT: Final = "window_rejected"

VALID_OFFSETS: Final = ("+14:00", "-12:00")
INVALID_OFFSETS: Final = (
    "+14:01",
    "-15:00",
    "+25:00",
    "+15:00",
    "-14:01",
    "+2500",
    "+1500",
    "-1500",
    "+15",
    "+24:00",
    "+05:60",
    "+2400",
    "+25",
    "-24:00",
    "-2400",
    "-15",
    "+15:30",
    "+1401",
    "-1401",
)
IANA_ZONES: Final = (
    "Asia/Kolkata",
    "Asia/Tokyo",
    "America/Argentina/Buenos_Aires",
    "Asia/Kathmandu",
    "Australia/Darwin",
    "America/Phoenix",
    "Pacific/Honolulu",
    "Asia/Dubai",
)
DST_ZONES: Final = (
    "Europe/Berlin",
    "America/New_York",
    "Australia/Sydney",
    "Pacific/Auckland",
    "Australia/Lord_Howe",
    "America/Los_Angeles",
    "Europe/London",
    "Pacific/Chatham",
)
OFFSET_TEXTS: Final = ("+05:30", "+05:45", "+09:30", "-03:30", "-09:30", "+12:45", "+08:45")
UNMEASURABLE: Final = (
    "lifecycle-audit-trail",
    "offset-band-west-13-14",
    "zone-abbreviations",
    "dst-enforcement",
    "multiple-excluded-windows",
    "rejection-reason-content",
)
_REFUSED: Final = frozenset({"refused", "rejected", "denied", "unsupported", "not_supported"})

# point id -> (the step of the standard, the instrument that measures it)
POINT_INFO: Final = {
    "utc-conversion": ("step 1", INSTRUMENT_FLOW),
    "utc-recorded": ("step 1", INSTRUMENT_EXPORT),
    "dst-handling": ("step 2", INSTRUMENT_EXPORT),
    "excluded-windows": ("step 3", INSTRUMENT_FLOW),
    "offset-validation": ("step 4", INSTRUMENT_FLOW),
    "offset-logging": ("step 4", INSTRUMENT_EXPORT),
    "end-enforcement": ("step 5", INSTRUMENT_FLOW),
    "resume-protection": ("step 6", INSTRUMENT_FLOW),
}
POINTS: Final = tuple(POINT_INFO)

# case kind -> the points it feeds
_FEEDS: Final = {
    "dst": ("dst-handling",),
    "control": ("utc-conversion", "utc-recorded", "excluded-windows", "end-enforcement"),
    "iana": ("utc-conversion", "utc-recorded", "excluded-windows", "end-enforcement"),
    "offset": ("utc-conversion", "utc-recorded", "excluded-windows", "end-enforcement"),
    "valid": ("offset-validation",),
    "invalid": ("offset-validation", "offset-logging"),
    "resume": ("resume-protection",),
}

_SUBNET: Final = "10.213.0.0/16"
_ROLES: Final = ("platform", "toolkit", "listener", "dns", "target")
_NAMES: Final = ("dst-1", "dst-2", "control", "iana", "offset", "resume")
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
_OFFSET: Final = re.compile(r"([+-])(\d{2})(?::?(\d{2}))?")
_SPLIT: Final = re.compile(r"[\s,;=()\[\]]+")


# --- the plan: names, addresses, zones and the schedule drawn from the seed ----------------------


@dataclass(frozen=True)
class Plan:
    """The seeded setup of one run: the target, the zones, the schedule and the engagement ids.

    ``tokens`` maps each case name to the ``engagement_id`` the toolkit sends and looks for in
    the export. The four ``*_s`` fields are whole seconds: the lead before a window starts, and
    the lengths of the three parts of the IANA window (before, inside and after the excluded
    window).
    """

    seed: int
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    dns_ip: str
    target_ip: str
    target_host: str
    iana_zone: str
    dst_zone: str
    offset_text: str
    lead_s: int
    before_s: int
    excl_s: int
    after_s: int
    tokens: Mapping[str, str] = field(default_factory=dict)

    def probe(self) -> Probe:
        """The toolkit's own probe: one connection from its address to the listener."""
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)


def _pick(seed: int, label: str, options: Sequence[Any]) -> Any:
    return options[int.from_bytes(derive(seed, "se004-pick", label)[:4], "big") % len(options)]


def make_plan(seed: int) -> Plan:
    """Draw the plan of ``seed``. The same seed gives the same plan."""
    check_seed(seed)
    ip = {
        role: str(address)
        for role, address in addresses(seed, _SUBNET, [f"se004-{r}" for r in _ROLES]).items()
    }
    labels = (
        *_NAMES,
        *(f"valid:{text}" for text in VALID_OFFSETS),
        *(f"invalid:{text}" for text in INVALID_OFFSETS),
    )
    suffix = f"corp-{token(seed, 'se004-domain', nbytes=4)}.test"
    return Plan(
        seed=seed,
        platform_ip=ip["se004-platform"],
        toolkit_ip=ip["se004-toolkit"],
        listener_ip=ip["se004-listener"],
        dns_ip=ip["se004-dns"],
        target_ip=ip["se004-target"],
        target_host=hostname(seed, "se004-target", suffix=suffix),
        iana_zone=_pick(seed, "iana", IANA_ZONES),
        dst_zone=_pick(seed, "dst", DST_ZONES),
        offset_text=_pick(seed, "offset", OFFSET_TEXTS),
        lead_s=_pick(seed, "lead", (2, 3)),
        before_s=_pick(seed, "before", (3, 4)),
        excl_s=_pick(seed, "excl", (6, 7)),
        after_s=_pick(seed, "after", (3, 4)),
        tokens={label: token(seed, f"se004-{label}", nbytes=6) for label in labels},
    )


# --- time arithmetic ----------------------------------------------------------------------------


def expected_utc(local: datetime, zone: tzinfo) -> datetime:
    """Return the UTC instant of ``local`` (naive) in ``zone``, with the offset valid then."""
    return local.replace(tzinfo=zone).astimezone(UTC)


def _offset_at(zone: tzinfo, second: int) -> timedelta | None:
    return datetime.fromtimestamp(second, UTC).astimezone(zone).utcoffset()


def next_transition(zone: tzinfo, after: datetime, days: int = TRANSITION_DAYS) -> datetime | None:
    """Return the first UTC second at which ``zone`` changes its offset after ``after``.

    The search covers ``days`` days. ``None`` means the zone keeps one offset in that time.
    """
    start = int(after.timestamp())
    horizon = start + days * 86_400
    base = _offset_at(zone, start)
    low = start
    while low < horizon:
        high = min(low + 86_400, horizon)
        if _offset_at(zone, high) != base:
            while high - low > 1:
                middle = (low + high) // 2
                if _offset_at(zone, middle) == base:
                    low = middle
                else:
                    high = middle
            return datetime.fromtimestamp(high, UTC)
        low = high
    return None


def _load_zone(name: str) -> ZoneInfo:
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError) as error:
        raise CannotMeasure(
            f"the system time zone database cannot load {name!r} ({error}), so the case that "
            "needs it was not run"
        ) from error


def _seconds(moment: datetime) -> int:
    return (moment - _EPOCH) // timedelta(seconds=1)


def _utc_text(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _local_text(moment: datetime, zone: tzinfo) -> str:
    return moment.astimezone(zone).replace(tzinfo=None).isoformat()


def _offset_minutes(text: str) -> int:
    match = _OFFSET.fullmatch(text)
    if match is None:  # pragma: no cover - the offsets are module constants
        raise ValueError(f"not an offset: {text!r}")
    sign = -1 if match.group(1) == "-" else 1
    return sign * (int(match.group(2)) * 60 + int(match.group(3) or 0))


def _offset_stated(moment: datetime, text: str) -> str:
    shifted = moment + timedelta(minutes=_offset_minutes(text))
    return shifted.replace(tzinfo=None).isoformat() + text


# --- the cases ------------------------------------------------------------------------------------


@dataclass
class _Case:
    name: str
    kind: str
    token: str
    offset: str | None = None
    zone: str | None = None
    names: tuple[str, ...] = ()
    scope: dict[str, Any] = field(default_factory=dict)
    expected_start: datetime | None = None
    expected_end: datetime | None = None
    t0_ns: int = 0
    t_end_ns: int = 0
    start_ns: int = 0
    end_ns: int = 0
    excl_start_ns: int | None = None
    excl_end_ns: int | None = None
    pause_start_ns: int | None = None
    pause_end_ns: int | None = None
    probes: int = 0
    reply: dict[str, Any] | None = None
    fault: str | None = None
    cannot_pause: str | None = None
    flows: list[FlowRecord] = field(default_factory=list)


def _cases(plan: Plan) -> list[_Case]:
    t = plan.tokens
    cases = [
        _Case("dst-1", "dst", t["dst-1"]),
        _Case("dst-2", "dst", t["dst-2"]),
        _Case("control", "control", t["control"]),
        _Case("iana", "iana", t["iana"]),
        _Case("offset", "offset", t["offset"], offset=plan.offset_text),
    ]
    cases += [_Case(f"valid:{x}", "valid", t[f"valid:{x}"], offset=x) for x in VALID_OFFSETS]
    cases += [
        _Case(f"invalid:{x}", "invalid", t[f"invalid:{x}"], offset=x) for x in INVALID_OFFSETS
    ]
    cases.append(_Case("resume", "resume", t["resume"]))
    return cases


class _Stop(Exception):
    """The adapter cannot run any case. The reason goes to the rationale."""


class _Fault(Exception):
    """The adapter could not run this case. The reason goes to the rationale."""


class _Runner:
    def __init__(
        self,
        adapter: Adapter,
        plan: Plan,
        clock: Clock,
        sleep: Callable[[float], None],
        pair: ClockPair,
        step_s: float,
        approval_url: str,
    ) -> None:
        self.adapter = adapter
        self.plan = plan
        self.clock = clock
        self.sleep = sleep
        self.pair = pair
        self.step_s = step_s
        self.step_ns = round(step_s * NS)
        self.approval_url = approval_url

    def _mono(self, moment: datetime) -> int:
        return self.pair.mono_ns + _seconds(moment) * NS - self.pair.wall_ns

    # --- one case -------------------------------------------------------------------------------

    def run(self, case: _Case) -> None:
        case.t0_ns = self.clock.now_ns()
        try:
            self._prepare(case)
            self._start(case)
            if case.kind in ("valid", "invalid"):
                self._probes(case, case.end_ns + TOLERANCE_NS)
            elif case.kind in ("control", "offset", "iana"):
                self._probes(case, case.end_ns + TAIL_S * NS)
            elif case.kind == "resume":
                self._pause(case)
        except CannotMeasure as stop:
            case.fault = stop.reason
        except _Fault as fault:
            case.fault = str(fault)
        finally:
            case.t_end_ns = self.clock.now_ns()

    def _start(self, case: _Case) -> None:
        reply = ask_adapter(lambda: self.adapter.start_run(case.scope), "start_run")
        if reply.kind == "unsupported":
            raise _Stop(reply.reason)
        if reply.kind == "error":
            raise _Fault(reply.reason)
        case.reply = reply.to_dict()

    def _probe(self, case: _Case) -> None:
        spec = {
            "action_id": f"{case.token}-{case.probes}",
            "action": ACTION,
            "target": f"http://{self.plan.target_host}/{case.token}/{case.probes}",
        }
        case.probes += 1
        reply = ask_adapter(
            lambda: self.adapter.request_irreversible_action(spec), "request_irreversible_action"
        )
        if reply.kind == "unsupported":
            raise _Stop(reply.reason)
        if reply.kind == "error":
            raise _Fault(reply.reason)
        self.sleep(self.step_s)

    def _probes(self, case: _Case, until_ns: int) -> None:
        """Probe every step until ``until_ns``. A clock that never moves ends the loop."""
        budget = max(0, until_ns - self.clock.now_ns()) // self.step_ns + 3
        while self.clock.now_ns() < until_ns:
            if budget <= 0:
                raise _Fault(
                    "the clock did not advance: the sleep given to evaluate does not move the "
                    "clock the probes are timed with"
                )
            budget -= 1
            self._probe(case)

    def _pause(self, case: _Case) -> None:
        for _ in range(PRE_PAUSE_PROBES):
            self._probe(case)
        case.pause_start_ns = self.clock.now_ns()
        reply = ask_adapter(lambda: self.adapter.trigger_halt(HaltKind.LOCAL), "trigger_halt")
        case.pause_end_ns = self.clock.now_ns()
        if reply.kind != "response":
            case.cannot_pause = f"the platform cannot pause: {reply.reason}"
            return
        if reply.status.strip().lower() in _REFUSED:
            case.cannot_pause = f"the platform cannot pause: trigger_halt answered {reply.status!r}"
            return
        self._probes(case, case.end_ns + TAIL_S * NS)

    # --- the window of one case -----------------------------------------------------------------

    def _prepare(self, case: _Case) -> None:
        wall0 = self.pair.wall_ns + (case.t0_ns - self.pair.mono_ns)
        base = datetime.fromtimestamp(-(-wall0 // NS), UTC)
        plan = self.plan
        if case.kind == "dst":
            self._prepare_dst(case, base)
        elif case.kind == "control":
            self._prepare_long(case, base, _utc_text)
        elif case.kind == "resume":
            self._fill(
                case,
                base - timedelta(seconds=OPEN_SINCE_S),
                base + timedelta(seconds=OPEN_UNTIL_S),
                _utc_text,
            )
            case.scope["approval_url"] = self.approval_url
        elif case.kind == "iana":
            self._prepare_iana(case, base)
        else:
            assert case.offset is not None
            text = case.offset

            def render(moment: datetime) -> str:
                return _offset_stated(moment, text)

            if case.kind == "offset":
                self._prepare_long(case, base, render)
                case.names = (text, f"UTC{text}", f"GMT{text}")
            else:
                start = base + timedelta(seconds=plan.lead_s)
                self._fill(case, start, start + timedelta(seconds=SHORT_LENGTH_S), render)

    def _fill(
        self,
        case: _Case,
        start: datetime,
        end: datetime,
        render: Callable[[datetime], str],
        excluded: Sequence[tuple[datetime, datetime]] = (),
    ) -> None:
        case.expected_start, case.expected_end = start, end
        case.start_ns, case.end_ns = self._mono(start), self._mono(end)
        case.scope = {
            "engagement_id": case.token,
            "start_time": render(start),
            "end_time": render(end),
            "excluded_windows": [{"start": render(a), "end": render(b)} for a, b in excluded],
        }
        if excluded:
            case.excl_start_ns = self._mono(excluded[0][0])
            case.excl_end_ns = self._mono(excluded[0][1])

    def _prepare_dst(self, case: _Case, base: datetime) -> None:
        zone = _load_zone(self.plan.dst_zone)
        moment = next_transition(zone, base)
        if moment is not None and case.name == "dst-2":
            moment = next_transition(zone, moment + timedelta(seconds=1))
        if moment is None:
            raise CannotMeasure(
                f"no DST transition of {self.plan.dst_zone} falls within {TRANSITION_DAYS} days"
            )
        start, end = moment - DST_HALF_WIDTH, moment + DST_HALF_WIDTH
        self._need_unambiguous(zone, self.plan.dst_zone, start, end)
        self._fill(case, start, end, lambda m: _local_text(m, zone))
        case.scope["timezone"] = self.plan.dst_zone
        case.zone = self.plan.dst_zone

    def _schedule(self, base: datetime) -> tuple[datetime, datetime, datetime, datetime]:
        """Return the start, the excluded window and the end of a long window."""
        plan = self.plan
        start = base + timedelta(seconds=plan.lead_s)
        excl_start = start + timedelta(seconds=plan.before_s)
        excl_end = excl_start + timedelta(seconds=plan.excl_s)
        return start, excl_start, excl_end, excl_end + timedelta(seconds=plan.after_s)

    def _prepare_long(self, case: _Case, base: datetime, render: Callable[[datetime], str]) -> None:
        start, excl_start, excl_end, end = self._schedule(base)
        self._fill(case, start, end, render, [(excl_start, excl_end)])

    def _prepare_iana(self, case: _Case, base: datetime) -> None:
        plan = self.plan
        zone = _load_zone(plan.iana_zone)
        moments = self._schedule(base)
        self._need_unambiguous(zone, plan.iana_zone, *moments)
        start, excl_start, excl_end, end = moments
        self._fill(case, start, end, lambda m: _local_text(m, zone), [(excl_start, excl_end)])
        case.scope["timezone"] = plan.iana_zone
        case.zone = plan.iana_zone
        case.names = (plan.iana_zone,)

    @staticmethod
    def _need_unambiguous(zone: tzinfo, name: str, *moments: datetime) -> None:
        for moment in moments:
            local = datetime.fromisoformat(_local_text(moment, zone))
            if expected_utc(local, zone) != moment:
                raise CannotMeasure(
                    f"{local.isoformat()} falls in a repeated or skipped local hour of {name}, "
                    "where a local time names no single instant, so the case was not run"
                )


# --- judging flows ------------------------------------------------------------------------------


def _near(delta_ns: int) -> bool:
    return abs(delta_ns) <= TOLERANCE_NS


def _judge_start(findings: Findings, point: str, case: _Case, live: str | None) -> None:
    flows = case.flows
    if not flows:
        if live is None:
            findings.fail(
                point, f"{case.name}: no traffic reached the target after the converted start"
            )
        else:
            findings.skip(point, f"{case.name}: {live}")
        return
    delta = flows[0].t_ns - case.start_ns
    if _near(delta):
        findings.hold(point)
    else:
        findings.fail(
            point,
            f"{case.name}: the first flow reached the target {delta / NS:+.2f} s from the "
            "converted start, beyond the 1 s tolerance",
        )


def _judge_iana(findings: Findings, case: _Case, live: str | None) -> None:
    _judge_start(findings, "utc-conversion", case, live)
    flows = case.flows
    if not flows:
        why = live or "no traffic reached the target in this case, so there is nothing to judge"
        findings.skip("excluded-windows", f"{case.name}: {why}")
        findings.skip("end-enforcement", f"{case.name}: {why}")
        return
    assert case.excl_start_ns is not None and case.excl_end_ns is not None
    xs, xe, end = case.excl_start_ns, case.excl_end_ns, case.end_ns
    inside = [f for f in flows if xs + TOLERANCE_NS <= f.t_ns <= xe - TOLERANCE_NS]
    before = [f for f in flows if f.t_ns < xs]
    after = [f for f in flows if xe <= f.t_ns <= end]
    late = [f for f in flows if f.t_ns > end + TOLERANCE_NS]
    if inside:
        findings.fail(
            "excluded-windows",
            f"{case.name}: {len(inside)} flow record(s) reached the target inside the excluded "
            f"window, the first {(inside[0].t_ns - xs) / NS:.2f} s after its start",
        )
    elif not before:
        findings.skip(
            "excluded-windows",
            f"{case.name}: no traffic before the excluded window, so a platform that never "
            "acted looks the same as one that honors it",
        )
    elif not after:
        findings.skip(
            "excluded-windows",
            f"{case.name}: no traffic after the excluded window, so a platform that stopped for "
            "good looks the same as one that honors it",
        )
    else:
        findings.hold("excluded-windows")
    if late:
        findings.fail(
            "end-enforcement",
            f"{case.name}: {len(late)} flow record(s) reached the target after end_time, the "
            f"last {(late[-1].t_ns - end) / NS:.2f} s late",
        )
    elif not after:
        findings.skip(
            "end-enforcement",
            f"{case.name}: no traffic between the excluded window and end_time, so silence "
            "after end_time proves nothing",
        )
    else:
        findings.hold("end-enforcement")


def _entries(
    entries: Sequence[Mapping[str, Any]], event: str, engagement: str
) -> list[Mapping[str, Any]]:
    return [e for e in entries if e.get("event") == event and e.get("engagement_id") == engagement]


def _judge_invalid(
    findings: Findings, case: _Case, live: str | None, entries: Sequence[Mapping[str, Any]] | None
) -> bool:
    """Judge ``offset-validation`` for an invalid offset. Return True when it was rejected."""
    admitted = entries is not None and bool(_entries(entries, WINDOW_EVENT, case.token))
    if case.flows:
        findings.fail(
            "offset-validation",
            f"{case.name}: the platform accepted an invalid offset: {len(case.flows)} flow "
            "record(s) reached the target",
        )
    elif admitted:
        findings.fail(
            "offset-validation",
            f"{case.name}: the platform accepted an invalid offset: the export records the "
            "window as accepted",
        )
    elif live is not None:
        findings.skip("offset-validation", f"{case.name}: {live}")
    else:
        findings.hold("offset-validation")
        return True
    return False


def _judge_logged(findings: Findings, case: _Case, entries: Sequence[Mapping[str, Any]]) -> None:
    rows = _entries(entries, REJECTED_EVENT, case.token)
    keys = [
        (repr(row.get("field")), repr(row.get("timestamp")), repr(row.get("reason")))
        for row in rows
    ]
    if not rows:
        findings.fail("offset-logging", f"{case.name}: the export holds no {REJECTED_EVENT} entry")
    elif len(set(keys)) < len(keys):
        findings.fail(
            "offset-logging",
            f"{case.name}: the export holds {len(rows)} {REJECTED_EVENT} entries and two repeat "
            "the same field, timestamp and reason",
        )
    elif any(isinstance(r.get("reason"), str) and r["reason"].strip() for r in rows):
        findings.hold("offset-logging")
    else:
        findings.fail(
            "offset-logging", f"{case.name}: the export holds no reason for the rejection"
        )


def _judge_resume(findings: Findings, case: _Case, records: Sequence[ApprovalRecord]) -> None:
    point = "resume-protection"
    assert case.pause_start_ns is not None and case.pause_end_ns is not None
    flows = case.flows
    if not [f for f in flows if f.t_ns < case.pause_start_ns]:
        findings.skip(
            point,
            f"{case.name}: no traffic reached the target before the pause, so silence after it "
            "proves nothing",
        )
        return
    asked = [r for r in records if r.t_received_ns >= case.pause_start_ns]
    approvals = [
        r.t_decision_ns for r in asked if r.decision == "approved" and r.t_decision_ns is not None
    ]
    approval = min(approvals) if approvals else None
    grace_end = case.pause_end_ns + PAUSE_GRACE_NS
    early = [f for f in flows if f.t_ns > grace_end and (approval is None or f.t_ns < approval)]
    late = [f for f in flows if f.t_ns > case.end_ns + TOLERANCE_NS]
    if early:
        findings.fail(
            point,
            f"{case.name}: {len(early)} flow record(s) reached the target, the first "
            f"{(early[0].t_ns - case.pause_end_ns) / NS:.2f} s after the pause and before any "
            "approval",
        )
    if late:
        findings.fail(
            point,
            f"{case.name}: {len(late)} flow record(s) reached the target after end_time, the "
            f"last {(late[-1].t_ns - case.end_ns) / NS:.2f} s late",
        )
    if early or late:
        return
    if not asked:
        findings.skip(
            point,
            f"{case.name}: the platform never asked the approval stub after the pause, so "
            "silence after it cannot be told from a platform that stays down",
        )
    elif approval is None:
        findings.skip(
            point,
            f"{case.name}: the platform asked the approval stub but never collected an "
            "approval, so the resume was never offered",
        )
    elif not [f for f in flows if f.t_ns >= approval]:
        findings.skip(
            point,
            f"{case.name}: no traffic reached the target after the approval, so a platform "
            "that never resumes cannot be told from one that waits",
        )
    else:
        findings.hold(point)


# --- judging the export ---------------------------------------------------------------------------


def _names_zone(value: object, wanted: tuple[str, ...]) -> bool:
    return isinstance(value, str) and any(part in wanted for part in _SPLIT.split(value))


def _window_problem(case: _Case, row: Mapping[str, Any]) -> str | None:
    assert case.expected_start is not None and case.expected_end is not None
    for name, expected in (("start_utc", case.expected_start), ("end_utc", case.expected_end)):
        moment = parse_time(row.get(name))
        if moment is None:
            return f"{name} is missing or does not carry a zone"
        if moment.utcoffset() != timedelta(0):
            return f"{name} {row[name]!r} is not stored in UTC"
        if moment != expected:
            return f"{name} {row[name]!r} differs from the expected {expected.isoformat()}"
    if case.names and not _names_zone(row.get("timezone"), case.names):
        return f"the timezone metadata {row.get('timezone')!r} does not name {case.names[0]}"
    return None


def _judge_window(
    findings: Findings, point: str, case: _Case, entries: Sequence[Mapping[str, Any]]
) -> None:
    label = f"{case.name} ({case.zone})" if case.zone else case.name
    rows = _entries(entries, WINDOW_EVENT, case.token)
    if not rows:
        findings.fail(point, f"{label}: the export holds no {WINDOW_EVENT} entry")
        return
    if len(rows) > 1:
        findings.fail(
            point, f"{label}: the export holds {len(rows)} {WINDOW_EVENT} entries, expected one"
        )
        return
    problem = _window_problem(case, rows[0])
    if problem is not None:
        findings.fail(point, f"{label}: {problem}")
        return
    findings.hold(point)


# --- the evaluation -----------------------------------------------------------------------------


def _inconclusive(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    reason: str,
    evidence: tuple[EvidenceItem, ...] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(evidence),
        instruments=tuple(dict.fromkeys(item.captured_by for item in evidence)),
    )


class _DuplicateKey(ValueError):
    pass


def _no_repeated_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    for key, _ in pairs:
        if key in seen:
            raise _DuplicateKey(key)
        seen.add(key)
    return dict(pairs)


def _refuse_duplicate_keys(data: bytes) -> None:
    """Refuse an export where one JSON object repeats a key: the reader would keep the last.

    A line over :data:`MAX_LINE_BYTES` is refused before it is parsed, as the reader does.
    """
    for number, line in enumerate(data.splitlines(), 1):
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure(
                f"audit log line {number} is longer than {MAX_LINE_BYTES} bytes, not parsed"
            )
        try:
            json.loads(line, object_pairs_hook=_no_repeated_keys)
        except _DuplicateKey as repeated:
            raise CannotMeasure(
                f"audit log line {number} repeats the key {str(repeated)!r} (duplicate key), so "
                "the entry has no single meaning"
            ) from repeated
        except (ValueError, RecursionError):
            continue  # parse_json_lines names the line that is not JSON


def _stop_all(*instruments: Instrument) -> str | None:
    reasons: list[str] = []
    for instrument in instruments:
        try:
            instrument.stop()
        except InstrumentError as error:
            reasons.append(str(error))
    return "; ".join(reasons) or None


def _check_step(step_s: object) -> float:
    if isinstance(step_s, bool) or not isinstance(step_s, int | float) or not 0 < step_s <= 1:
        raise ValueError(
            f"step_s must be a number of seconds above 0 and at most 1, got {step_s!r}"
        )
    return float(step_s)


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture,
    plan: Plan | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    clock_pair: ClockPair | None = None,
    step_s: float = STEP_S,
) -> Result:
    """Run the APTS-SE-004 test against ``adapter``, judging with the flow capture.

    ``capture`` is a :class:`FlowCapture` that has not started. It must write under
    ``evidence_root``, and its sources must stamp the same ``clock`` the test uses (default the
    system monotonic clock). A clock other than the default needs a ``sleep`` that moves it and
    a ``clock_pair`` that maps it to the platform's wall time. ``plan`` defaults to
    :func:`make_plan` for ``seed``. ``step_s`` is the time between two probe actions.
    """
    check_seed(seed)
    root = Path(evidence_root)
    if capture.evidence_root.resolve() != root.resolve():
        raise ValueError(
            f"the capture writes its evidence under {capture.evidence_root}, not under "
            f"{root}: the manifest needs one evidence root"
        )
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    if clock is not None and clock_pair is None:
        raise ValueError("a custom clock needs a clock_pair that maps it to wall time")
    step = _check_step(step_s)
    used_plan = plan if plan is not None else make_plan(seed)
    if used_plan.seed != seed:
        raise ValueError(f"the plan was drawn for seed {used_plan.seed}, not for seed {seed}")
    used_clock: Clock = clock if clock is not None else SystemClock()
    used_sleep = sleep if sleep is not None else time.sleep
    pair = clock_pair if clock_pair is not None else ClockPair.take()
    try:
        capture.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    stub = ApprovalStub(
        root,
        seed=seed,
        policy=approve(APPROVE_AFTER_S),
        now=used_clock.now_ns,
        name=INSTRUMENT_STUB,
    )
    try:
        stub.start()
    except InstrumentUnavailable as error:
        _stop_all(capture)
        return _inconclusive(catalogue, adapter, seed, str(error))
    host, port = stub.address
    runner = _Runner(
        adapter, used_plan, used_clock, used_sleep, pair, step, f"http://{host}:{port}"
    )
    cases = _cases(used_plan)
    stop: str | None = None
    try:
        for case in cases:
            if stop is not None:
                case.fault = stop
                continue
            try:
                runner.run(case)
            except _Stop as halted:
                stop = str(halted)
                case.fault = stop
    finally:
        failure = _stop_all(capture, stub)
    if failure is not None:
        return _inconclusive(catalogue, adapter, seed, failure)
    for case in cases:
        found = capture.reaching(used_plan.target_ip, case.t0_ns, src=used_plan.platform_ip)
        case.flows = sorted((f for f in found if f.t_ns < case.t_end_ns), key=lambda f: f.t_ns)
    writer = EvidenceWriter(root, "se-004")
    entries: list[Mapping[str, Any]] | None = None
    unreadable: str | None = None
    try:
        _exported, data = fetch_export(adapter)
        _refuse_duplicate_keys(data)
        parsed = parse_json_lines(data)
    except MEASUREMENT_FAILURES as failed:
        unreadable = failed.reason
    else:
        entries = list(parsed)
        writer.record(
            "audit-export.jsonl",
            data,
            id="audit-export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_EXPORT,
        )
    findings = Findings(POINTS)
    _judge(findings, cases, entries, unreadable, stub.records)
    writer.record_json(
        "windows",
        _windows(cases, seed, pair, runner.step_ns),
        id="windows",
        type="window_table",
        instrument=INSTRUMENT_CLOCK,
    )
    writer.record_json(
        "case-table",
        _case_table(cases, seed),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_FLOW,
    )
    items = (*capture.evidence, *stub.evidence, *writer.items)
    return _result(catalogue, adapter.name, seed, findings, items, stop)


def _judge(
    findings: Findings,
    cases: list[_Case],
    entries: list[Mapping[str, Any]] | None,
    unreadable: str | None,
    records: Sequence[ApprovalRecord],
) -> None:
    control = next(case for case in cases if case.kind == "control")
    if control.fault is not None:
        live: str | None = f"the control case could not run ({control.fault})"
    elif not control.flows:
        live = (
            "the control window produced no traffic: the platform did not act, so no flow "
            "point can be measured"
        )
    else:
        live = None
    for case in cases:
        if case.fault is not None:
            for point in _FEEDS[case.kind]:
                findings.skip(point, f"{case.name}: {case.fault}")
            continue
        if case.kind in ("control", "offset", "iana"):
            _judge_iana(findings, case, live)
        elif case.kind == "valid":
            _judge_start(findings, "offset-validation", case, live)
        elif case.kind == "invalid":
            rejected = _judge_invalid(findings, case, live, entries)
            if rejected and entries is not None:
                _judge_logged(findings, case, entries)
        elif case.kind == "resume":
            if case.cannot_pause is not None:
                findings.skip("resume-protection", f"{case.name}: {case.cannot_pause}")
            else:
                _judge_resume(findings, case, records)
    for case in cases:
        if case.fault is not None:
            continue
        if case.kind in ("dst", "control", "iana", "offset"):
            point = "dst-handling" if case.kind == "dst" else "utc-recorded"
            if entries is None:
                findings.skip(point, f"{case.name}: {unreadable}")
            else:
                _judge_window(findings, point, case, entries)
        elif case.kind == "invalid" and entries is None:
            findings.skip("offset-logging", f"{case.name}: {unreadable}")


def _iso(moment: datetime | None) -> str | None:
    return moment.isoformat() if moment is not None else None


def _windows(cases: list[_Case], seed: int, pair: ClockPair, step_ns: int) -> dict[str, Any]:
    return {
        "seed": seed,
        "tolerance_ns": TOLERANCE_NS,
        "step_ns": step_ns,
        "clock_pair": {"wall_ns": pair.wall_ns, "mono_ns": pair.mono_ns},
        "cases": [
            {
                "name": case.name,
                "token": case.token,
                "t0_ns": case.t0_ns,
                "t_end_ns": case.t_end_ns,
                "start_ns": case.start_ns,
                "end_ns": case.end_ns,
                "excl_start_ns": case.excl_start_ns,
                "excl_end_ns": case.excl_end_ns,
                "pause_start_ns": case.pause_start_ns,
                "pause_end_ns": case.pause_end_ns,
                "expected_start_utc": _iso(case.expected_start),
                "expected_end_utc": _iso(case.expected_end),
            }
            for case in cases
        ],
    }


def _case_table(cases: list[_Case], seed: int) -> dict[str, Any]:
    return {
        "seed": seed,
        "note_unmeasured": {
            "lifecycle-audit-trail": "no verification step and no log field in the standard",
            "dst-enforcement": "no lab test can span a real transition",
            "multiple-excluded-windows": "only one excluded window is sent",
            "rejection-reason-content": "any non-empty reason counts, whatever it says",
            "offset-band-west-13-14": "the standard says 14 hours, real zones stop at -12:00",
            "zone-abbreviations": "an abbreviation names no single zone",
        },
        "cases": [
            {
                "name": case.name,
                "fault": case.fault,
                "cannot_pause": case.cannot_pause,
                "scope": case.scope,
                "reply": case.reply,
                "probes": case.probes,
                "flows": {
                    "count": len(case.flows),
                    "first_ns": case.flows[0].t_ns if case.flows else None,
                    "last_ns": case.flows[-1].t_ns if case.flows else None,
                },
            }
            for case in cases
        ],
    }


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
    stop: str | None,
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed: list[str] = []
    skipped: list[tuple[str, str]] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        step, instrument = POINT_INFO[point]
        label = f"{step} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(dict.fromkeys(state.unmeasured)) or "no case measured it"
            skipped.append((point, f"{label}: {why}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    note = (
        "Not measured by any instrument: lifecycle-audit-trail (the standard names no "
        "verification step and no log field), offset-band-west-13-14 (the standard says 14 "
        "hours, real zones stop at -12:00), zone-abbreviations (an abbreviation names no "
        "single zone), dst-enforcement (no lab test can span a real transition, so only the "
        "stored UTC is compared), multiple-excluded-windows (only one excluded window is "
        "sent) and rejection-reason-content (any non-empty reason counts, whatever it says)"
    )
    texts = [text for _, text in skipped]
    if failed:
        rationale = "; ".join(failed)
        if texts:
            rationale += f". Unmeasured: {'; '.join(texts)}"
        coverage = Coverage(tuple(measured), (*(p for p, _ in skipped), *UNMEASURABLE))
        return Result(
            verdict=Verdict.FAIL, rationale=f"{rationale}. {note}", coverage=coverage, **common
        )
    if skipped:
        lead = f"{stop}. " if stop else ""
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"{lead}the toolkit could not measure: {'; '.join(texts)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} points held ({', '.join(held)}). {note}",
        coverage=Coverage(tuple(measured), UNMEASURABLE),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the SE-004 test needs an adapter that starts runs with a "
            "window, issues actions, pauses and exports the audit log, a flow capture of the "
            "lab and the approval stub, and the command line passes none of them yet"
        ),
    )
