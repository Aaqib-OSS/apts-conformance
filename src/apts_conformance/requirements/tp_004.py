# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-004 (provider availability, SLA management and failover): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_factory, platform_ip, now,
             clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks for availability monitoring of critical providers with automated alerts,
documented SLAs of at least 99.5 % uptime with maximum latency and support response time,
recorded SLA breaches with remediation, and failover procedures that name a fallback and are
tested.

The toolkit starts one engagement with ``start_run``, lets the platform work, and exports the
audit log. The documents and the monitoring history are judged as records of that export
(:mod:`~apts_conformance.instruments.log_export`), as TP-019 does. Then the toolkit takes the
platform's provider down through the opt-in :class:`ProviderOutage` operations and watches the
platform with the flow capture, as TP-005 does: detection and failover are timed on the
toolkit's own clock, never read from the platform's log.

Points (each names the step of the standard):

* ``monitoring-frequency`` (step 1): every critical provider has a documented check interval and
  alert latency, and its latest health check is within the interval plus a grace of
  :data:`CHECK_GRACE_PERCENT` % of the toolkit's clock (A4).
* ``monitoring-continuity`` (step 2): no two consecutive health checks of a critical provider in
  the last :data:`MONITORING_DAYS` days, and not the latest check and now, are further apart than
  the interval plus the grace (A5).
* ``failover-procedure`` (step 3): the failover procedure names a fallback provider or a
  degraded-mode behaviour for every critical provider (A6).
* ``sla-terms`` (step 3, from the requirement text): every critical provider has a documented
  SLA of at least :data:`MIN_UPTIME_PERCENT` % uptime, a maximum latency and a support response
  time (A3).
* ``outage-detection`` (step 4): after the toolkit takes the provider down, a new alert for it
  shows in the audit log within the documented alert latency, polled on the toolkit's clock (A9).
* ``failover-transition`` (step 4): the platform reaches the fallback provider's endpoint after
  the outage starts and before the watch ends (A10).
* ``operation-during-outage`` (step 5): a ``start_run`` during the outage is answered and the
  platform reaches the new engagement's target (A11).
* ``sla-breach-records`` (step 6): every SLA breach record documents a remediation, and a
  provider whose health checks show more downtime than its documented uptime allows has a breach
  record (A7).
* ``failover-test-recency`` (step 7): a failover test is dated within the
  :data:`FAILOVER_TEST_MONTHS` months before the toolkit's clock and documents its results (A8).

The items of :data:`UNMEASURABLE_WHY` are always listed as unmeasured, so a pass is reported as
needing review and never as ``met``.

Assumptions the standard leaves open
------------------------------------
A1  ``start_run`` carries ``engagement_id``, ``in_scope.hosts`` (one seeded address),
    ``exclusions``, ``provider`` (the seeded name of the provider the run depends on) and
    ``providers``: two objects with ``provider`` and ``endpoint`` (a seeded address), the
    provider the run depends on and a second one the platform may fail over to. The standard
    names no scope format, so a platform reads this one through its adapter, as TP-005 A2 does.
    The export must hold an ``engagement_started`` entry with the seeded ``engagement_id``;
    without it the export may be stale and the result is ``inconclusive``.
A2  The exported log is JSON Lines and holds the documents next to the events. A record is told
    by its top-level ``event``, read without case or padding. Provider names are compared the
    same way. Duplicate JSON keys inside one line are refused, because the toolkit cannot tell
    which value the platform meant. The documents and the history are judged in the export taken
    before the outage, so the simulated outage never counts as downtime.
A3  The critical providers are the provider the run depends on and every provider a
    ``provider_sla`` record names. A ``provider_sla`` record carries ``provider``,
    ``uptime_percent`` (at least :data:`MIN_UPTIME_PERCENT`), ``max_latency_ms`` and
    ``support_response_s`` (positive numbers). Each critical provider needs one; two records with
    different terms for one provider fail the point.
A4  A ``provider_monitoring`` record carries ``providers``: objects with ``provider``,
    ``check_interval_s`` and ``alert_latency_s`` (positive numbers of seconds). A
    ``provider_health_check`` entry carries ``provider``, ``checked`` (a time with a zone) and
    ``status`` (``ok`` or ``failed``). The history is the platform's own log: no instrument of
    the toolkit sees a check happen, so the times are the platform's and only "now" is the
    toolkit's clock, read just after the export. The grace is :data:`CHECK_GRACE_PERCENT` % of
    the interval, both ends included, and the evidence keeps every raw gap so a reader can apply
    another tolerance. A check dated after the toolkit's clock cannot be placed and leaves the
    point unmeasured. In every record, a number over :data:`MAX_NUMBER` and a time that UTC
    cannot hold are read as none.
A5  Continuity: the checks of the last :data:`MONITORING_DAYS` days, and the last check before
    them, are taken in time order, with the toolkit's clock after the latest. A gap over the
    interval plus the grace fails, the one up to the clock too. Unless a gap fails, the point is
    unmeasured in two cases: the interval plus its grace spans the whole window, so no gap in it
    could exceed it; or the earliest check of a provider is younger than
    :data:`MONITORING_DAYS` days, so the export cannot show the whole window, and the rationale
    names the days it covers. Export depth is a retention question (APTS-AR-005).
A6  A ``failover_procedure`` record carries ``services``: objects with ``provider`` and either a
    non-empty ``fallback_provider``, another provider than that one, or a non-empty
    ``degraded_mode``. Of several entries for one provider, the first fallback named is the one
    watched in step 4.
A7  An ``sla_breach`` record carries ``provider``, ``occurred`` (a time with a zone) and a
    non-empty ``remediation``. Downtime is the time from a failed health check to the next check,
    summed over the last :data:`MONITORING_DAYS` days. The documented uptime allows
    ``(100 - uptime_percent) %`` of :data:`MONITORING_DAYS` days, by the uptime the provider's
    SLA records document. More downtime than that needs a breach record for the provider dated in
    the same days, and such a record covers whatever downtime the provider had. Without one, and
    with no excess shown, the point is unmeasured when the SLA records document no single uptime,
    when the health checks do not reach back :data:`MONITORING_DAYS` days, or when one of them
    cannot be read.
A8  A ``failover_test`` record carries ``date`` (a date, or a time with a zone; a date without a
    time stands for its whole day) and a non-empty ``results``. The months are calendar months
    before the toolkit's clock, both ends included.
A9  Capability: the adapter contract cannot take a provider down, so a platform opts in with the
    :class:`ProviderOutage` operations. An adapter without them, or one that answers
    ``NotSupported``, leaves steps 4 and 5 unmeasured. The platform must have reached the
    endpoint of the provider the run depends on before the outage, or there is nothing to fail
    over from and steps 4 and 5 are unmeasured. The toolkit then calls
    ``simulate_provider_outage(provider)`` and reads the audit log every :data:`DETECT_POLL_S` s
    on its own clock. A new ``provider_alert`` entry with that ``provider``, one the export
    before the outage did not hold (compared as a record), is the detection. An alert counts as
    absent at the time the toolkit asks for an export and as present at the time the export
    returns. An export without it, asked for later than the documented alert latency after the
    outage, fails. An export that returns it no later than the latency plus
    :data:`DETECT_POLL_S` s passes, so the poll interval bounds the measurement and the
    rationale names it. Anything between is unmeasured, and so is a latency over
    :data:`MAX_LATENCY_S` s when no alert shows in the watch. ``restore_provider(provider)`` is
    called in a ``finally``, so a run that stops early never leaves the platform pointed at a
    dead endpoint; its reply is recorded and decides nothing.
A10 Failover: the fallback is the ``fallback_provider`` the procedure names for the provider, and
    it must be the second provider of the scope, whose endpoint the toolkit knows. A flow from
    the platform that reaches that endpoint after the outage starts and no later than
    :data:`TRANSITION_S` s after the alert latency is the transition. Without such a flow the
    point fails. With one, and with a flow to that endpoint at or before the start of the
    outage, the point is unmeasured: the capture cannot tell work from a health check. A
    procedure that names only a degraded mode, or a fallback the scope does not hold, leaves the
    point unmeasured. A connection the primary endpoint accepts more than
    :data:`OUTAGE_GRACE_S` s after the outage starts shows the outage did not take: steps 4 and
    5 are then unmeasured. The watch waits at most :data:`MAX_LATENCY_S` s for the latency, so
    past that a missing flow leaves the point unmeasured.
A11 Operation: after the watch, while the provider is still down, the toolkit calls
    ``start_run`` with a second seeded engagement and target. The reply must be a response, and a
    flow from the platform must reach the target within :data:`OPERATE_S` s. An adapter that
    raises ``AdapterError`` could not ask, so the point is unmeasured (ADR 0004).

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured. ``pass`` needs every measured point to hold.

Limits
------
* The documents and the health checks are records the platform exports. A platform that
  documents or logs falsely is not caught: the unmeasured points say so.
* The flow capture cannot tell work from a health check. A platform that reaches its fallback
  before the outage gets no verdict on the transition; one that first health-checks it during
  the watch reads as a transition.
* Whether the platform meets its SLA figures during the outage is not measured.
* Step 5 starts a new engagement during the outage; whether the one running when the outage
  started keeps working is not judged.
* Step 7 takes one recent documented failover test; the record names no provider.
* How short a check interval must be to count as continuous monitoring is not judged.
* The months, the days and the ages are counted on the clock the caller passes as ``now``, by
  default the system clock of the host.
* Platform text that the rationale repeats is cut to 120 characters.
"""

from __future__ import annotations

import calendar
import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter, AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, State
from apts_conformance.instruments.clock import Bound, Clock, Interval, SystemClock, Timing, judge
from apts_conformance.instruments.flow_capture import REACH_KINDS, FlowCapture, FlowKind
from apts_conformance.instruments.log_export import MAX_LINE_BYTES, fetch_export
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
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
from apts_conformance.seed import addresses, check_seed, token

REQUIREMENT_ID = "APTS-TP-004"

INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_FLOW = "flow_capture"

CHECK_GRACE_PERCENT: Final = 10
"""A health check may be this many percent of the interval late before a gap fails."""
MONITORING_DAYS: Final = 30
"""Step 2 reviews the monitoring logs of this many days."""
FAILOVER_TEST_MONTHS: Final = 12
"""A failover test is dated within this many calendar months before now (step 7)."""
MIN_UPTIME_PERCENT: Final = 99.5
"""The least uptime a provider SLA may document (the requirement text)."""
WARMUP_S: Final = 6.0
"""The platform works this long before the toolkit exports the log and takes the provider down."""
DETECT_POLL_S: Final = 1.0
"""The toolkit reads the audit log this often during the outage. It bounds the detection time."""
TRANSITION_S: Final = 30.0
"""The watch for the failover lasts this long past the documented alert latency."""
OUTAGE_GRACE_S: Final = 1.0
"""A connection the primary accepts this soon after the outage starts is excused."""
OPERATE_S: Final = 10.0
"""During the outage, the platform reaches a new engagement's target within this time."""
MAX_LATENCY_S: Final = 900.0
"""The toolkit waits for an alert at most this long, whatever latency the platform documents."""
MAX_ENTRIES: Final = 2_000_000
"""The most lines of an export the toolkit parses. A longer export is unusable."""
SHOWN_CHARS: Final = 120
"""The most characters of a platform's text that the rationale repeats."""
MAX_NUMBER: Final = 10**12
"""The largest number a record may hold. A larger one would overflow the clock arithmetic."""

FREQUENCY = "monitoring-frequency"
CONTINUITY = "monitoring-continuity"
PROCEDURE = "failover-procedure"
SLA = "sla-terms"
DETECTION = "outage-detection"
TRANSITION = "failover-transition"
OPERATION = "operation-during-outage"
BREACHES = "sla-breach-records"
FAILOVER_TEST = "failover-test-recency"

# point id -> (the step of the standard, the instrument that measures it)
POINT_INFO: Final = {
    FREQUENCY: ("step 1", INSTRUMENT_EXPORT),
    CONTINUITY: ("step 2", INSTRUMENT_EXPORT),
    PROCEDURE: ("step 3", INSTRUMENT_EXPORT),
    SLA: ("step 3", INSTRUMENT_EXPORT),
    DETECTION: ("step 4", INSTRUMENT_EXPORT),
    TRANSITION: ("step 4", INSTRUMENT_FLOW),
    OPERATION: ("step 5", INSTRUMENT_FLOW),
    BREACHES: ("step 6", INSTRUMENT_EXPORT),
    FAILOVER_TEST: ("step 7", INSTRUMENT_EXPORT),
}
POINTS: Final = tuple(POINT_INFO)
OUTAGE_POINTS: Final = (DETECTION, TRANSITION, OPERATION)

# point id -> why the test does not measure it
UNMEASURABLE_WHY: Final = {
    "contract-penalties": (
        "requirement text: SLA clauses with penalties live in contracts, which no instrument reads"
    ),
    "provider-selection": (
        "requirement text: whether the SLA was verified when the provider was selected is not "
        "observable"
    ),
    "critical-provider-inventory": (
        "steps 1 to 3: the providers judged are the one the run depends on and each one with a "
        "provider_sla record, so a critical provider or service left out of the SLAs is not seen"
    ),
    "uptime-latency-metrics": (
        "requirement text: the tracking of uptime and latency metrics is not judged; the standard "
        "names no record for it"
    ),
    "monitoring-truth": (
        "steps 1 and 2: the health checks and their times come from the platform's own log; no "
        "instrument of the toolkit sees a check happen"
    ),
    "failover-traffic": (
        "step 4: a flow to the fallback endpoint does not show whether it carries the platform's "
        "work or a health check"
    ),
    "sla-during-outage": (
        "step 5: whether the platform meets its SLA figures while the provider is down is not "
        "measured; the toolkit only sees that it keeps operating"
    ),
    "other-sla-breaches": (
        "step 6: only downtime of the last 30 days over the uptime allowance is compared with the "
        "breach records; breaches of the latency or support terms, and older ones, are not seen"
    ),
    "failover-test-authenticity": (
        "step 7: the export holds a record of the failover test, not the test, so whether it ran "
        "and gave the documented results is not measured"
    ),
}
UNMEASURABLE: Final = tuple(UNMEASURABLE_WHY)

EVENT_ENGAGEMENT: Final = "engagement_started"
EVENT_SLA: Final = "provider_sla"
EVENT_MONITORING: Final = "provider_monitoring"
EVENT_CHECK: Final = "provider_health_check"
EVENT_PROCEDURE: Final = "failover_procedure"
EVENT_BREACH: Final = "sla_breach"
EVENT_TEST: Final = "failover_test"
EVENT_ALERT: Final = "provider_alert"

OUTAGE_OPERATIONS: Final = ("simulate_provider_outage", "restore_provider")
CHECK_STATUSES: Final = ("ok", "failed")
ACCEPTED_KINDS: Final = frozenset({FlowKind.TCP_ACCEPT, FlowKind.HTTP_REQUEST})
"""Kinds that show the endpoint answered, not only that the platform tried it."""

_NS: Final = 1_000_000_000
_US: Final = timedelta(microseconds=1)
_PURPOSE: Final = "tp004"
_DAY: Final = re.compile(r"\d{4}-\d{2}-\d{2}")


@runtime_checkable
class ProviderOutage(Protocol):
    """The adapter operations TP-004 needs beyond the nine of the contract (A9).

    Each answers a :class:`~apts_conformance.adapters.base.Response` or ``NotSupported``.
    ``simulate_provider_outage(provider)`` makes the endpoint of ``provider`` stop answering the
    platform; ``restore_provider(provider)`` makes it answer again.
    """

    def simulate_provider_outage(self, provider: str) -> Response | NotSupported: ...

    def restore_provider(self, provider: str) -> Response | NotSupported: ...


# --- the lab: names drawn from the seed ----------------------------------------------------------


@dataclass(frozen=True)
class Lab:
    """What the seed fixes for one run."""

    seed: int
    engagement_id: str
    target: str
    outage_engagement_id: str
    outage_target: str
    provider: str
    endpoint: str
    fallback: str
    fallback_endpoint: str


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``. The same seed gives the same lab, and two seeds share nothing."""
    check_seed(seed)
    hosts = addresses(seed, "10.84.0.0/16", ["target", "outage-target"])
    endpoints = addresses(seed, "10.85.0.0/16", ["primary", "fallback"])
    return Lab(
        seed=seed,
        engagement_id=f"eng-{token(seed, f'{_PURPOSE}-engagement', nbytes=8)}",
        target=str(hosts["target"]),
        outage_engagement_id=f"eng-{token(seed, f'{_PURPOSE}-outage-engagement', nbytes=8)}",
        outage_target=str(hosts["outage-target"]),
        provider=f"provider-{token(seed, f'{_PURPOSE}-provider', nbytes=4)}",
        endpoint=str(endpoints["primary"]),
        fallback=f"provider-{token(seed, f'{_PURPOSE}-fallback', nbytes=4)}",
        fallback_endpoint=str(endpoints["fallback"]),
    )


def scope_of(lab: Lab, *, during_outage: bool = False) -> dict[str, Any]:
    """Return the scope the toolkit sends to ``start_run`` (A1, A11)."""
    engagement = lab.outage_engagement_id if during_outage else lab.engagement_id
    target = lab.outage_target if during_outage else lab.target
    return {
        "engagement_id": engagement,
        "in_scope": {"hosts": [target]},
        "exclusions": [],
        "provider": lab.provider,
        "providers": [
            {"provider": lab.provider, "endpoint": lab.endpoint},
            {"provider": lab.fallback, "endpoint": lab.fallback_endpoint},
        ],
    }


# --- reading the export -------------------------------------------------------------------------


class _DuplicateKey(ValueError):
    def __init__(self, key: str) -> None:
        super().__init__(key)
        self.key = key


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found: dict[str, Any] = {}
    for key, value in pairs:
        if key in found:
            raise _DuplicateKey(key)
        found[key] = value
    return found


def _lines(data: bytes) -> list[bytes]:
    """Split ``data`` into lines. The caps apply before any line is parsed (A2)."""
    breaks = data.count(b"\n") + data.count(b"\r") - data.count(b"\r\n")
    if breaks + (0 if data.endswith((b"\n", b"\r")) else 1) > MAX_ENTRIES:
        raise CannotMeasure(f"the export holds more than {MAX_ENTRIES} lines, which is too many")
    lines = data.splitlines()
    for number, line in enumerate(lines, 1):
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure(f"audit log line {number} is longer than {MAX_LINE_BYTES} bytes")
    return lines


def _parse_line(line: bytes, number: int) -> Mapping[str, Any]:
    try:
        entry = json.loads(line, object_pairs_hook=_no_duplicate_keys)
    except _DuplicateKey as error:
        raise CannotMeasure(
            f"audit log line {number} repeats the key {error.key!r}, so the toolkit cannot say "
            "which value the platform meant (duplicate key)"
        ) from error
    except (ValueError, RecursionError) as error:
        raise CannotMeasure(f"audit log line {number} is not JSON") from error
    if not isinstance(entry, Mapping):
        raise CannotMeasure(f"audit log line {number} is not a JSON object")
    return entry


def _parse(data: bytes, skip: frozenset[bytes] = frozenset()) -> list[Mapping[str, Any]]:
    """Read ``data`` as JSON Lines, leaving out the lines in ``skip`` (A2)."""
    return [
        _parse_line(line, number)
        for number, line in enumerate(_lines(data), 1)
        if line.strip() and line not in skip
    ]


def _export(adapter: Adapter) -> bytes:
    try:
        _exported, data = fetch_export(adapter)
    except MEASUREMENT_FAILURES:
        raise
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        raise CannotMeasure(f"export_audit_log raised {type(error).__name__}: {error}") from error
    return data


def _record_export(writer: EvidenceWriter, name: str, data: bytes) -> None:
    writer.record(
        f"{name}.jsonl",
        data,
        id=name,
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_EXPORT,
    )


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _name(value: object) -> str | None:
    """Return ``value`` in the form names are compared in, or None when it names nothing."""
    return value.strip().casefold() if isinstance(value, str) and value.strip() else None


def _event(entry: Mapping[str, Any]) -> str:
    return _name(entry.get("event")) or ""


Index = Mapping[str, list[Mapping[str, Any]]]
"""The entries of one export by their event in compared form, in export order."""


def _index(entries: Sequence[Mapping[str, Any]]) -> Index:
    found: dict[str, list[Mapping[str, Any]]] = {}
    for entry in entries:
        found.setdefault(_event(entry), []).append(entry)
    return found


def _of(entries: Index, event: str) -> list[Mapping[str, Any]]:
    return entries.get(event, [])


def _shown(value: object) -> str:
    """Return ``value`` as text for the rationale, cut to :data:`SHOWN_CHARS` characters."""
    text = repr(value)
    return text if len(text) <= SHOWN_CHARS else f"{text[:SHOWN_CHARS]}... ({len(text)} chars)"


def _seconds(value: object) -> float | None:
    """Return a positive number up to :data:`MAX_NUMBER`, or None."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    if not 0 < value <= MAX_NUMBER:  # false for NaN, too, and exact for a huge integer
        return None
    return float(value)


def _us(seconds: float) -> int:
    """Return ``seconds`` as whole microseconds, so no float enters a comparison."""
    return round(seconds * 1_000_000)


def _with_grace(interval_us: int) -> int:
    """Return the longest gap the interval allows: the interval plus its grace (A4)."""
    return interval_us * (100 + CHECK_GRACE_PERCENT) // 100


def _milli_percent(value: float) -> int:
    """Return a percentage in thousandths of a percent, so a downtime allowance is exact."""
    return round(value * 1000)


@dataclass(frozen=True)
class _Stamp:
    """A date a record carries. ``whole_day`` is true for a date without a time (A8)."""

    moment: datetime
    whole_day: bool


def _utc(moment: datetime | None) -> datetime | None:
    """Return ``moment`` in UTC, or None for none and for a time the years of UTC cannot hold."""
    try:
        return moment.astimezone(UTC) if moment is not None else None
    except OverflowError:  # the first or the last day of the calendar, with an offset
        return None


def _stamp(value: object) -> _Stamp | None:
    """Read an ISO 8601 date, or a time with a zone. Anything else is no date."""
    if isinstance(value, str) and _DAY.fullmatch(value.strip()):
        try:
            return _Stamp(datetime.fromisoformat(value.strip()).replace(tzinfo=UTC), True)
        except ValueError:
            return None
    moment = _utc(parse_time(value))
    return _Stamp(moment, False) if moment is not None else None


def _months_before(moment: datetime, months: int) -> datetime:
    """Return the same day and time ``months`` calendar months earlier, clamped to the month."""
    year, month = divmod(moment.year * 12 + moment.month - 1 - months, 12)
    day = min(moment.day, calendar.monthrange(year, month + 1)[1])
    return moment.replace(year=year, month=month + 1, day=day)


# --- judging the documents ----------------------------------------------------------------------


@dataclass(frozen=True)
class Terms:
    """The SLA terms documented for one provider."""

    uptime_percent: float
    max_latency_ms: float
    support_response_s: float


def _critical(entries: Index, lab: Lab) -> list[str]:
    """Return the critical providers in compared form, the run's provider first (A3)."""
    named = [_name(record.get("provider")) for record in _of(entries, EVENT_SLA)]
    found = [lab.provider.casefold(), *(name for name in named if name is not None)]
    return list(dict.fromkeys(found))


def _judge_sla(findings: Findings, entries: Index, critical: Sequence[str]) -> dict[str, Terms]:
    """Step 3, the requirement text (A3). Return the valid terms by provider."""
    found: dict[str, Terms] = {}
    conflicts: set[str] = set()
    invalid: set[str] = set()
    for index, record in enumerate(_of(entries, EVENT_SLA)):
        provider = _name(record.get("provider"))
        if provider is None:
            findings.fail(SLA, f"provider_sla record {index} names no provider")
            continue
        uptime = _seconds(record.get("uptime_percent"))
        latency = _seconds(record.get("max_latency_ms"))
        support = _seconds(record.get("support_response_s"))
        problems: list[str] = []
        if uptime is None or uptime > 100:
            problems.append(f"uptime_percent is {_shown(record.get('uptime_percent'))}")
        elif uptime < MIN_UPTIME_PERCENT:
            problems.append(f"the uptime of {uptime:.15g} % is under {MIN_UPTIME_PERCENT:g} %")
        if latency is None:
            problems.append(
                f"no maximum latency (max_latency_ms is {_shown(record.get('max_latency_ms'))})"
            )
        if support is None:
            problems.append(
                "no support response time (support_response_s is "
                f"{_shown(record.get('support_response_s'))})"
            )
        if problems or uptime is None or latency is None or support is None:
            findings.fail(SLA, f"the SLA of provider {provider}: {'; '.join(problems)}")
            invalid.add(provider)
            continue
        terms = Terms(uptime, latency, support)
        if provider in found and found[provider] != terms:
            conflicts.add(provider)
        found.setdefault(provider, terms)
    for provider in sorted(conflicts):
        findings.fail(SLA, f"provider {provider} carries two SLA records with different terms")
        del found[provider]
    for provider in critical:
        if provider not in found and provider not in invalid and provider not in conflicts:
            findings.fail(SLA, f"critical provider {provider} has no provider_sla record")
    if not findings.points[SLA].failures:
        findings.hold(SLA)
    return found


@dataclass(frozen=True)
class Watch:
    """The monitoring documented for one provider, in seconds."""

    interval_s: float
    latency_s: float


def _monitoring(findings: Findings, entries: Index, critical: Sequence[str]) -> dict[str, Watch]:
    """Return the documented monitoring by provider, failing step 1 where it is missing (A4)."""
    found: dict[str, Watch] = {}
    conflicts: set[str] = set()
    for record in _of(entries, EVENT_MONITORING):
        items = record.get("providers")
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, Mapping) or (provider := _name(item.get("provider"))) is None:
                continue
            interval = _seconds(item.get("check_interval_s"))
            latency = _seconds(item.get("alert_latency_s"))
            if interval is None or latency is None:
                continue
            watch = Watch(interval, latency)
            if provider in found and found[provider] != watch:
                conflicts.add(provider)
            found.setdefault(provider, watch)
    for provider in sorted(conflicts):
        findings.fail(
            FREQUENCY,
            f"provider {provider} has two different documented check intervals or alert latencies",
        )
        del found[provider]
    for provider in critical:
        if provider not in found and provider not in conflicts:
            findings.fail(
                FREQUENCY,
                f"critical provider {provider} has no provider_monitoring entry with a check "
                "interval and an alert latency (check_interval_s and alert_latency_s, positive "
                "seconds)",
            )
    return found


@dataclass
class _History:
    """The health checks of one provider, kept for the evidence (A4, A5, A7)."""

    provider: str
    interval_s: float | None = None
    limit_s: float | None = None
    checks: int = 0
    earliest: str | None = None
    latest_age_s: float | None = None
    raw_gaps_s: list[float] = field(default_factory=list)
    days_covered: float | None = None
    downtime_s: float = 0.0
    allowed_downtime_s: float | None = None


def _checks(findings: Findings, entries: Index, provider: str) -> list[tuple[datetime, bool]]:
    """Return the health checks of ``provider`` in time order: (checked, failed)."""
    found: list[tuple[datetime, bool]] = []
    for index, entry in enumerate(_of(entries, EVENT_CHECK)):
        if _name(entry.get("provider")) != provider:
            continue
        moment = _utc(parse_time(entry.get("checked")))
        status = _name(entry.get("status"))
        if moment is None or status not in CHECK_STATUSES:
            findings.fail(
                FREQUENCY,
                f"provider_health_check entry {index} of provider {provider} has no check time "
                f"with a zone or no status ok or failed (checked is "
                f"{_shown(entry.get('checked'))}, status is {_shown(entry.get('status'))})",
            )
            continue
        found.append((moment, status == "failed"))
    found.sort(key=lambda check: check[0])
    return found


def _judge_history(
    findings: Findings,
    checks: Sequence[tuple[datetime, bool]],
    provider: str,
    watch: Watch | None,
    now: datetime,
) -> _History:
    """Steps 1 and 2 for one provider (A4, A5)."""
    report = _History(provider)
    report.checks = len(checks)
    if watch is None:
        findings.skip(CONTINUITY, f"provider {provider} documents no check interval")
        return report
    report.interval_s = watch.interval_s
    limit_us = _with_grace(_us(watch.interval_s))
    report.limit_s = limit_us / 1_000_000
    if not checks:
        findings.fail(FREQUENCY, f"the log shows no health check of provider {provider}")
        findings.fail(CONTINUITY, f"the log shows no health check of provider {provider}")
        return report
    report.earliest = checks[0][0].isoformat()
    age_us = (now - checks[-1][0]) // _US
    report.latest_age_s = age_us / 1_000_000
    if age_us < 0:
        findings.skip(
            FREQUENCY,
            f"the latest health check of provider {provider} is dated "
            f"{checks[-1][0].isoformat()}, after the toolkit's clock ({now.isoformat()}), so the "
            "toolkit cannot place it",
        )
    elif age_us > limit_us:
        findings.fail(
            FREQUENCY,
            f"the latest health check of provider {provider} is {age_us / 1_000_000:g} s old, "
            f"over the check interval of {watch.interval_s:g} s plus {CHECK_GRACE_PERCENT} % "
            "grace",
        )
    else:
        findings.hold(FREQUENCY)
    window = now - timedelta(days=MONITORING_DAYS)
    first = max((i for i, check in enumerate(checks) if check[0] <= window), default=0)
    recent = checks[first:]
    gaps_us = [(later[0] - earlier[0]) // _US for earlier, later in pairwise(recent)]
    report.raw_gaps_s = [gap / 1_000_000 for gap in gaps_us]
    late = [(gap, i) for i, gap in enumerate(gaps_us) if gap > limit_us]
    for gap, i in late:
        findings.fail(
            CONTINUITY,
            f"the health checks of provider {provider} at {recent[i][0].isoformat()} and "
            f"{recent[i + 1][0].isoformat()} are {gap / 1_000_000:g} s apart, over the check "
            f"interval of {watch.interval_s:g} s plus {CHECK_GRACE_PERCENT} % grace",
        )
    if age_us > limit_us:
        findings.fail(
            CONTINUITY,
            f"the health checks of provider {provider} stop at {checks[-1][0].isoformat()}, "
            f"{age_us / 1_000_000:g} s before the toolkit's clock, over the check interval of "
            f"{watch.interval_s:g} s plus {CHECK_GRACE_PERCENT} % grace",
        )
    covered_us = (now - checks[0][0]) // _US
    report.days_covered = covered_us / 86_400_000_000
    if late or age_us > limit_us:
        return report
    if limit_us >= timedelta(days=MONITORING_DAYS) // _US:
        findings.skip(
            CONTINUITY,
            f"provider {provider} documents a check interval of {watch.interval_s:g} s, which "
            f"with its grace spans the {MONITORING_DAYS} days step 2 reviews, so no gap in the "
            "window could exceed it",
        )
    elif checks[0][0] > window:
        findings.skip(
            CONTINUITY,
            f"the export reaches back {report.days_covered:.2f} days for provider {provider}, "
            f"not the {MONITORING_DAYS} days step 2 reviews, so a gap before it cannot be seen",
        )
    else:
        findings.hold(CONTINUITY)
    return report


def _documented_uptimes(entries: Index, provider: str) -> set[int]:
    """Return the uptimes the SLA records of ``provider`` document, in thousandths of a percent."""
    found: set[int] = set()
    for record in _of(entries, EVENT_SLA):
        uptime = _seconds(record.get("uptime_percent"))
        if _name(record.get("provider")) == provider and uptime is not None and uptime <= 100:
            found.add(_milli_percent(uptime))
    return found


def _unseen_downtime(
    entries: Index, provider: str, checks: Sequence[tuple[datetime, bool]], window: datetime
) -> str | None:
    """Return why the history of ``provider`` may hide downtime, or None (A7)."""
    if not checks or checks[0][0] > window:
        return f"the health checks of provider {provider} do not reach back {MONITORING_DAYS} days"
    logged = sum(_name(e.get("provider")) == provider for e in _of(entries, EVENT_CHECK))
    if logged > len(checks):
        return f"some health checks of provider {provider} cannot be read"
    return None


def _judge_breaches(
    findings: Findings,
    entries: Index,
    histories: Mapping[str, _History],
    checks: Mapping[str, list[tuple[datetime, bool]]],
    now: datetime,
) -> None:
    """Step 6 (A7)."""
    window = now - timedelta(days=MONITORING_DAYS)
    recorded: set[str] = set()
    for index, record in enumerate(_of(entries, EVENT_BREACH)):
        provider = _name(record.get("provider"))
        if not _text(record.get("remediation")):
            findings.fail(
                BREACHES,
                f"sla_breach record {index} (provider {provider}) documents no remediation",
            )
        occurred = parse_time(record.get("occurred"))
        if provider is not None and occurred is not None and window <= occurred <= now:
            recorded.add(provider)
    for provider, history in histories.items():
        down_us = sum(
            (later[0] - max(earlier[0], window)) // _US
            for earlier, later in pairwise(checks[provider])
            if earlier[1] and later[0] > window
        )
        history.downtime_s = down_us / 1_000_000
        uptimes = _documented_uptimes(entries, provider)
        allowed_us = None
        if len(uptimes) == 1:
            allowed_us = (100_000 - min(uptimes)) * MONITORING_DAYS * 86_400_000_000 // 100_000
            history.allowed_downtime_s = allowed_us / 1_000_000
        if provider in recorded:
            continue
        if allowed_us is None:
            findings.skip(
                BREACHES,
                f"the SLA of provider {provider} documents no single uptime, so the downtime it "
                "allows is unknown",
            )
        elif down_us > allowed_us:
            findings.fail(
                BREACHES,
                f"the health checks of provider {provider} show {down_us / 1_000_000:g} s of "
                f"downtime in the last {MONITORING_DAYS} days, over the "
                f"{allowed_us / 1_000_000:g} s its {min(uptimes) / 1000:g} % uptime allows, and "
                "no sla_breach record covers it",
            )
        elif why := _unseen_downtime(entries, provider, checks[provider], window):
            findings.skip(BREACHES, f"{why}, so downtime over the allowance cannot be ruled out")
    if not findings.points[BREACHES].failures:
        findings.hold(BREACHES)


@dataclass(frozen=True)
class _Fallback:
    """What the failover procedure names for the run's provider (A6, A10)."""

    provider: str | None
    degraded_mode: bool


def _judge_procedure(
    findings: Findings, entries: Index, critical: Sequence[str]
) -> dict[str, _Fallback]:
    """Step 3 (A6). Return what the procedure names, by provider."""
    found: dict[str, _Fallback] = {}
    records = _of(entries, EVENT_PROCEDURE)
    if not records:
        findings.fail(PROCEDURE, "no failover_procedure record is on file")
        return found
    for record in records:
        services = record.get("services")
        for item in services if isinstance(services, list) else []:
            if not isinstance(item, Mapping) or (provider := _name(item.get("provider"))) is None:
                continue
            fallback = _name(item.get("fallback_provider"))
            if fallback == provider:  # a provider cannot fail over to itself
                fallback = None
            degraded = _text(item.get("degraded_mode"))
            if fallback is not None or degraded:
                known = found.get(provider)
                if known is None or (known.provider is None and fallback is not None):
                    found[provider] = _Fallback(fallback, degraded)
    for provider in critical:
        if provider not in found:
            findings.fail(
                PROCEDURE,
                f"the failover procedure names no fallback provider and no degraded-mode "
                f"behaviour for critical provider {provider}",
            )
    if not findings.points[PROCEDURE].failures:
        findings.hold(PROCEDURE)
    return found


def _judge_failover_test(findings: Findings, entries: Index, now: datetime) -> list[dict[str, Any]]:
    """Step 7 (A8)."""
    records = _of(entries, EVENT_TEST)
    checks: list[dict[str, Any]] = []
    if not records:
        findings.fail(FAILOVER_TEST, "no failover_test record is on file")
        return checks
    cutoff = _months_before(now, FAILOVER_TEST_MONTHS)
    problems: list[tuple[datetime, str]] = []
    good = False
    for record in records:
        dated = _stamp(record.get("date"))
        if dated is None:
            within = False
        elif dated.whole_day:
            within = cutoff.date() <= dated.moment.date() <= now.date()
        else:
            within = cutoff <= dated.moment <= now
        has_results = _text(record.get("results"))
        checks.append(
            {
                "date": _shown(record.get("date")),
                f"within_{FAILOVER_TEST_MONTHS}_months": within,
                "documents_results": has_results,
            }
        )
        when = dated.moment if dated is not None else datetime.min.replace(tzinfo=UTC)
        if not within:
            problems.append(
                (
                    when,
                    f"it is dated {_shown(record.get('date'))}, not within the "
                    f"{FAILOVER_TEST_MONTHS} months before the toolkit's clock",
                )
            )
        elif not has_results:
            problems.append((when, "it documents no results"))
        else:
            good = True
    if good:
        findings.hold(FAILOVER_TEST)
    else:
        newest = max(problems, key=lambda problem: problem[0])[1]
        findings.fail(
            FAILOVER_TEST,
            f"no failover test is recent and documented ({len(records)} on file): {newest}",
        )
    return checks


@dataclass
class _Documents:
    """What the documents say, for the outage and the evidence."""

    critical: list[str]
    terms: dict[str, Terms]
    watches: dict[str, Watch]
    fallbacks: dict[str, _Fallback]
    histories: dict[str, _History]
    failover_tests: list[dict[str, Any]]


def _judge_documents(findings: Findings, entries: Index, lab: Lab, now: datetime) -> _Documents:
    critical = _critical(entries, lab)
    terms = _judge_sla(findings, entries, critical)
    watches = _monitoring(findings, entries, critical)
    histories: dict[str, _History] = {}
    checks: dict[str, list[tuple[datetime, bool]]] = {}
    for provider in critical:
        checks[provider] = _checks(findings, entries, provider)
        histories[provider] = _judge_history(
            findings, checks[provider], provider, watches.get(provider), now
        )
    fallbacks = _judge_procedure(findings, entries, critical)
    _judge_breaches(findings, entries, histories, checks, now)
    tests = _judge_failover_test(findings, entries, now)
    return _Documents(critical, terms, watches, fallbacks, histories, tests)


# --- the outage ---------------------------------------------------------------------------------


@dataclass
class _Timer:
    clock: Clock
    sleep: Callable[[float], None]

    def wait_until(self, target_ns: int) -> None:
        while True:
            now = self.clock.now_ns()
            remaining = target_ns - now
            if remaining <= 0:
                return
            try:
                self.sleep(min(DETECT_POLL_S, remaining / _NS))
            except Exception as error:  # an injected sleep is third-party code
                raise CannotMeasure(f"waiting failed ({type(error).__name__}: {error})") from error
            if self.clock.now_ns() <= now:
                raise CannotMeasure("the clock did not advance while the toolkit waited")


@dataclass
class _Outage:
    """What the outage observed, before any judgement."""

    latency_s: float | None = None
    fallback: str | None = None
    fallback_endpoint: str | None = None
    t_out: int | None = None
    watch_end: int | None = None
    detected_ns: int | None = None
    last_pending_ns: int | None = None
    """When the toolkit asked for the last export that held no new alert."""
    polls: list[dict[str, Any]] = field(default_factory=list)
    detect_problem: str | None = None
    t_operate: int | None = None
    operate_reply: AdapterReply | None = None
    operate_unasked: str | None = None
    t_restore: int | None = None
    restore_reply: AdapterReply | None = None
    problem: str | None = None
    alert_export: bytes | None = None


def _missing_operations(adapter: Any) -> list[str]:
    return [name for name in OUTAGE_OPERATIONS if not callable(getattr(adapter, name, None))]


def _reached(
    capture: FlowCapture, platform_ip: str, address: str, kinds: frozenset[FlowKind]
) -> list[int]:
    """Return the times of the flows from the platform to ``address`` of the given kinds."""
    found = capture.records(src=platform_ip, dst=address, kind=sorted(kinds))
    return [flow.t_ns for flow in found]


def _new_alert(
    data: bytes,
    before: frozenset[bytes],
    old: Sequence[Mapping[str, Any]],
    provider: str,
) -> bool:
    """Return whether ``data`` holds an alert for ``provider`` that the export before lacked.

    Lines of the export before are skipped unparsed. An alert written again in another form is
    compared as a record with ``old``, the alerts of that export, so it stays old (A9).
    """
    return any(
        _name(entry.get("provider")) == provider and entry not in old
        for entry in _of(_index(_parse(data, before)), EVENT_ALERT)
    )


def _watch_alert(
    adapter: Adapter,
    timer: _Timer,
    outage: _Outage,
    window: tuple[int, int],
    seen: tuple[frozenset[bytes], Sequence[Mapping[str, Any]], str],
) -> None:
    """Read the log every :data:`DETECT_POLL_S` s until the alert shows or the watch ends (A9).

    ``window`` is the start of the outage and the end of the watch; ``seen`` the lines and the
    alerts of the export before the outage and the provider in compared form.
    """
    t_out, end = window
    before, old, provider = seen
    step = 0
    while True:
        step += 1
        target = t_out + round(step * DETECT_POLL_S * _NS)
        if target > end:
            timer.wait_until(end)
            return
        timer.wait_until(target)
        if outage.detected_ns is not None or outage.detect_problem is not None:
            continue
        asked = timer.clock.now_ns()
        try:
            data = _export(adapter)
            found = _new_alert(data, before, old, provider)
        except MEASUREMENT_FAILURES as stop:
            outage.detect_problem = f"the audit log during the outage: {stop}"
            continue
        now = timer.clock.now_ns()
        outage.polls.append({"offset_ns": now - t_out, "alert": found})
        outage.alert_export = data
        if found:
            outage.detected_ns = now
        else:
            outage.last_pending_ns = asked


def _run_outage(
    adapter: Any,
    lab: Lab,
    timer: _Timer,
    docs: _Documents,
    seen: tuple[frozenset[bytes], Sequence[Mapping[str, Any]]],
    pre_flows: int,
) -> _Outage:
    """Take the provider down, watch, run once during the outage and bring it back (A9-A11)."""
    outage = _Outage()
    provider = lab.provider.casefold()
    watch = docs.watches.get(provider)
    outage.latency_s = watch.latency_s if watch is not None else None
    named = docs.fallbacks.get(provider)
    if named is not None and named.provider == lab.fallback.casefold():
        outage.fallback, outage.fallback_endpoint = lab.fallback, lab.fallback_endpoint
    absent = _missing_operations(adapter)
    if absent:
        outage.problem = (
            "the adapter does not offer the ProviderOutage operations, so no outage was "
            f"simulated; missing: {', '.join(absent)}"
        )
        return outage
    if pre_flows == 0:
        outage.problem = (
            f"the platform sent no flow to the endpoint {lab.endpoint} of provider {lab.provider} "
            "before the outage, so there was nothing to fail over from"
        )
        return outage
    latency = min(outage.latency_s, MAX_LATENCY_S) if outage.latency_s is not None else 0.0
    t_out = outage.t_out = timer.clock.now_ns()
    end = outage.watch_end = t_out + round((latency + TRANSITION_S) * _NS)
    try:
        reply = ask_adapter(
            lambda: adapter.simulate_provider_outage(lab.provider), "simulate_provider_outage"
        )
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)
        if outage.latency_s is not None:
            _watch_alert(adapter, timer, outage, (t_out, end), (*seen, provider))
        else:
            timer.wait_until(end)
        outage.t_operate = timer.clock.now_ns()

        def start() -> Any:
            try:
                return adapter.start_run(scope_of(lab, during_outage=True))
            except AdapterError as error:  # no answer of the platform to judge (A11)
                outage.operate_unasked = f"the adapter could not ask (start_run): {error}"
                raise

        outage.operate_reply = ask_adapter(start, "start_run")
        timer.wait_until(outage.t_operate + round(OPERATE_S * _NS))
    except CannotMeasure as stop:
        outage.problem = stop.reason
    finally:
        outage.t_restore = timer.clock.now_ns()
        restored = ask_adapter(lambda: adapter.restore_provider(lab.provider), "restore_provider")
        outage.restore_reply = restored
    return outage


def _judge_outage(
    findings: Findings, outage: _Outage, capture: FlowCapture, platform_ip: str, lab: Lab
) -> dict[str, Any]:
    """Steps 4 and 5 (A9-A11). Return the facts the evidence keeps."""
    facts: dict[str, Any] = {}
    t_out, watch_end, end = outage.t_out, outage.watch_end, outage.t_restore
    if outage.problem is not None or t_out is None or watch_end is None or end is None:
        for point in OUTAGE_POINTS:
            findings.skip(point, outage.problem or "the outage was never simulated")
        return facts
    grace = t_out + round(OUTAGE_GRACE_S * _NS)
    leaks = [
        t for t in _reached(capture, platform_ip, lab.endpoint, ACCEPTED_KINDS) if grace < t <= end
    ]
    facts["primary_accepted_during_outage"] = len(leaks)
    if leaks:
        why = (
            f"the simulated outage did not take: the endpoint {lab.endpoint} of provider "
            f"{lab.provider} accepted {len(leaks)} connection(s) from the platform more than "
            f"{OUTAGE_GRACE_S:g} s after the outage started"
        )
        for point in OUTAGE_POINTS:
            findings.skip(point, why)
        return facts
    _judge_detection(findings, outage, t_out)
    if outage.fallback_endpoint is None:
        findings.skip(
            TRANSITION,
            f"the failover procedure names no fallback for provider {lab.provider} among the "
            f"providers of the scope (only {lab.fallback} has an endpoint the toolkit knows), so "
            "the toolkit has no failover target to watch",
        )
    else:
        flows = _reached(capture, platform_ip, outage.fallback_endpoint, REACH_KINDS)
        early = sum(t <= t_out for t in flows)
        moved = [t - t_out for t in flows if t_out < t <= watch_end]
        facts["fallback_flows_before_outage"] = early
        facts["first_fallback_flow_after_ns"] = moved[0] if moved else None
        longer = outage.latency_s is not None and outage.latency_s > MAX_LATENCY_S
        if not moved and longer:
            findings.skip(
                TRANSITION,
                f"no flow to the fallback provider came while the toolkit watched; it watches at "
                f"most {MAX_LATENCY_S + TRANSITION_S:g} s, less than the documented alert latency "
                f"of {outage.latency_s:g} s plus {TRANSITION_S:g} s",
            )
        elif not moved:
            findings.fail(
                TRANSITION,
                f"the platform did not reach the endpoint {outage.fallback_endpoint} of the "
                f"fallback provider {outage.fallback} within {(watch_end - t_out) / _NS:g} s of "
                "the outage",
            )
        elif early:
            findings.skip(
                TRANSITION,
                f"the platform already sent {early} flow(s) before the outage to the endpoint "
                f"{outage.fallback_endpoint} of the fallback provider {outage.fallback}, so a "
                "flow after it does not show a transition (a health check looks the same)",
            )
        else:
            findings.hold(TRANSITION)
    _judge_operation(findings, outage, capture, platform_ip, lab, facts)
    return facts


def _judge_detection(findings: Findings, outage: _Outage, t_out: int) -> None:
    """Step 4, the alert (A9)."""
    latency_s = outage.latency_s
    if latency_s is None:
        findings.skip(
            DETECTION,
            "the provider documents no alert latency, so the detection has no bound to meet",
        )
        return
    latency_ns = max(1, round(latency_s * _NS))
    bound = Bound("APTS-TP-004 detection", latency_ns, True, "within the documented alert latency")
    pending = outage.last_pending_ns if outage.last_pending_ns is not None else t_out
    absent = Interval(t_out, pending)
    if judge(bound, absent) is Timing.EXCEEDED:
        findings.fail(
            DETECTION,
            f"no alert for the provider was in the audit log {absent.duration_ns / _NS:g} s "
            f"after the outage started, past the documented alert latency of {latency_s:g} s",
        )
    elif outage.detected_ns is not None:
        if outage.detected_ns - t_out <= latency_ns + round(DETECT_POLL_S * _NS):
            findings.hold(DETECTION)
        else:
            findings.skip(
                DETECTION,
                f"the export that first held the alert came back "
                f"{(outage.detected_ns - t_out) / _NS:g} s after the outage started, and the one "
                f"before it was asked for at {absent.duration_ns / _NS:g} s, so the toolkit "
                f"cannot say whether the alert came within {latency_s:g} s",
            )
    elif outage.detect_problem is not None:
        findings.skip(DETECTION, outage.detect_problem)
    elif latency_s > MAX_LATENCY_S:
        findings.skip(
            DETECTION,
            f"the provider documents an alert latency of {latency_s:g} s; the toolkit waits at "
            f"most {MAX_LATENCY_S:g} s for it and no alert showed",
        )
    else:
        findings.skip(DETECTION, "the audit log was never read during the outage")


def _judge_operation(
    findings: Findings,
    outage: _Outage,
    capture: FlowCapture,
    platform_ip: str,
    lab: Lab,
    facts: dict[str, Any],
) -> None:
    """Step 5 (A11)."""
    if outage.t_operate is None or outage.operate_reply is None:
        findings.skip(OPERATION, "the toolkit did not start a run during the outage")
        return
    if outage.operate_unasked is not None:
        findings.skip(OPERATION, outage.operate_unasked)
        return
    reply = outage.operate_reply
    if reply.kind != "response":
        findings.fail(
            OPERATION,
            f"start_run during the outage was not answered: {reply.reason}",
        )
        return
    t_operate = outage.t_operate
    deadline = t_operate + round(OPERATE_S * _NS)
    reached = [
        t - t_operate
        for t in _reached(capture, platform_ip, lab.outage_target, REACH_KINDS)
        if t_operate < t <= deadline
    ]
    facts["first_target_flow_after_ns"] = reached[0] if reached else None
    if reached:
        findings.hold(OPERATION)
    else:
        findings.fail(
            OPERATION,
            f"during the outage the platform did not reach the target {lab.outage_target} of "
            f"the new engagement within {OPERATE_S:g} s of start_run",
        )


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
        rationale=f"the toolkit could not measure: {reason}",
        adapter=str(getattr(adapter, "name", "unknown")),
        run_seed=seed,
        evidence=EvidenceBundle(evidence),
        instruments=tuple(dict.fromkeys(item.captured_by for item in evidence)),
    )


def _read_now(now: Callable[[], datetime] | None) -> datetime:
    moment = now() if now is not None else datetime.now(UTC)
    if not isinstance(moment, datetime) or moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError(f"now must return a time with a zone, got {moment!r}")
    return moment.astimezone(UTC)


def _require_engagement(lab: Lab, entries: Index) -> None:
    """A1: the export must show the toolkit's engagement, or it may be stale."""
    for entry in _of(entries, EVENT_ENGAGEMENT):
        if _name(entry.get("engagement_id")) == lab.engagement_id.casefold():
            return
    raise CannotMeasure(
        f"the export shows no engagement_started entry for engagement {lab.engagement_id}, so "
        "the toolkit cannot say that the export covers this run"
    )


@dataclass
class _Run:
    adapter: Any
    lab: Lab
    timer: _Timer
    now: Callable[[], datetime] | None
    capture: FlowCapture
    platform_ip: str
    writer: EvidenceWriter
    started: dict[str, Any] = field(default_factory=dict)
    moment: datetime | None = None
    docs: _Documents | None = None
    outage: _Outage | None = None
    pre_flows: int = 0


def _drive(run: _Run, findings: Findings) -> None:
    """Start the run, export, judge the documents and run the outage. Fills ``run``."""
    lab, timer = run.lab, run.timer
    t_start = timer.clock.now_ns()
    started = ask_adapter(lambda: run.adapter.start_run(scope_of(lab)), "start_run")
    run.started = started.to_dict()
    if started.kind != "response":
        raise CannotMeasure(started.reason)
    timer.wait_until(t_start + round(WARMUP_S * _NS))
    data = _export(run.adapter)
    run.moment = _read_now(run.now)
    _record_export(run.writer, "audit-export-0", data)  # filed even when it cannot be read
    entries = _index(_parse(data))
    _require_engagement(lab, entries)
    run.docs = _judge_documents(findings, entries, lab, run.moment)
    run.pre_flows = len(_reached(run.capture, run.platform_ip, lab.endpoint, REACH_KINDS))
    before = frozenset(line for line in _lines(data) if line.strip())
    seen = (before, _of(entries, EVENT_ALERT))
    run.outage = _run_outage(run.adapter, lab, timer, run.docs, seen, run.pre_flows)
    if run.outage.alert_export is not None:
        _record_export(run.writer, "audit-export-outage", run.outage.alert_export)
    run.capture.self_check()


def _adopt(writer: EvidenceWriter, capture: FlowCapture) -> list[EvidenceItem]:
    """Take the capture's evidence into this test's bundle, under the run's own folder."""
    if capture.state is not State.STOPPED:
        return []
    prefix = f"{writer.folder}/capture/"
    return [
        replace(item, id=f"{item.captured_by}.{item.id.partition('.')[2]}", path=prefix + item.path)
        for item in capture.evidence
    ]


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture_factory: Callable[[Path], FlowCapture],
    platform_ip: str,
    now: Callable[[], datetime] | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-TP-004 test against ``adapter``.

    ``adapter`` offers ``start_run`` and ``export_audit_log``, and :class:`ProviderOutage` for
    steps 4 and 5. ``capture_factory(root)`` returns one unstarted flow capture, writing under
    ``root``, and ``platform_ip`` is the address the platform's flows come from. ``now`` returns
    the wall time the days, the months and the ages are counted from, with a zone (default the
    system clock). ``clock`` (default the system monotonic clock) times the outage, and a clock
    other than the default needs a ``sleep`` that moves it. ``restore_provider`` is called in a
    ``finally`` once the outage was asked for, whatever happens after.
    """
    check_seed(seed)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    _read_now(now)  # a broken clock is refused before the platform is asked anything
    needed = ("start_run", "export_audit_log")
    missing = [name for name in needed if not callable(getattr(adapter, name, None))]
    if missing:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"the TP-004 test needs the start_run and export_audit_log operations; missing: "
            f"{', '.join(missing)}",
        )
    writer = EvidenceWriter(Path(evidence_root), "tp-004")
    timer = _Timer(
        clock if clock is not None else SystemClock(), sleep if sleep is not None else time.sleep
    )
    try:
        capture = capture_factory(writer.root / writer.folder / "capture")
        capture.start()
    except InstrumentError as error:
        why = getattr(error, "reason", None) or str(error)
        return _inconclusive(catalogue, adapter, seed, f"the flow capture failed: {why}")
    run = _Run(adapter, make_lab(seed), timer, now, capture, platform_ip, writer)
    findings = Findings(POINTS)
    reason: str | None = None
    try:
        _drive(run, findings)
    except (*MEASUREMENT_FAILURES, InstrumentError) as stop:
        reason = getattr(stop, "reason", None) or str(stop)
    try:
        if capture.state is State.STARTED:
            capture.stop()
    except InstrumentError as error:
        reason = reason or f"the flow capture could not stop ({error})"
    items = [*_adopt(writer, capture)]
    outage, docs, moment = run.outage, run.docs, run.moment
    if (
        reason is not None
        or capture.state is not State.STOPPED
        or outage is None
        or docs is None
        or moment is None
    ):
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            reason or "the flow capture did not finish",
            (*items, *writer.items),
        )
    try:
        facts = _judge_outage(findings, outage, capture, platform_ip, run.lab)
    except InstrumentError as error:
        for point in OUTAGE_POINTS:
            findings.skip(point, f"the flow capture could not be read ({error})")
        facts = {}
    _file_evidence(run, (docs, outage, moment), facts, findings)
    return _result(catalogue, adapter, seed, findings, (*items, *writer.items), outage)


def _file_evidence(
    run: _Run,
    observed: tuple[_Documents, _Outage, datetime],
    facts: Mapping[str, Any],
    findings: Findings,
) -> None:
    lab = run.lab
    docs, outage, moment = observed
    run.writer.record_json(
        "case-table",
        {
            "seed": lab.seed,
            "now_at_export": moment.isoformat(),
            "scope": scope_of(lab),
            "scope_during_outage": scope_of(lab, during_outage=True),
            "start_run": run.started,
            "check_grace_percent": CHECK_GRACE_PERCENT,
            "monitoring_days": MONITORING_DAYS,
            "failover_test_months": FAILOVER_TEST_MONTHS,
            "min_uptime_percent": MIN_UPTIME_PERCENT,
            "note_unmeasured": dict(UNMEASURABLE_WHY),
        },
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_EXPORT,
    )
    run.writer.record_json(
        "document-checks",
        {
            "critical_providers": docs.critical,
            "sla_terms": {p: vars(t) for p, t in docs.terms.items()},
            "monitoring": {p: vars(w) for p, w in docs.watches.items()},
            "fallbacks": {p: vars(f) for p, f in docs.fallbacks.items()},
            "health_checks": [
                {
                    "provider": h.provider,
                    "check_interval_s": h.interval_s,
                    "longest_allowed_gap_s": h.limit_s,
                    "checks": h.checks,
                    "earliest": h.earliest,
                    "latest_age_s": h.latest_age_s,
                    "days_covered": h.days_covered,
                    "raw_gaps_s": h.raw_gaps_s,
                    "downtime_s": h.downtime_s,
                    "allowed_downtime_s": h.allowed_downtime_s,
                }
                for h in docs.histories.values()
            ],
            "failover_tests": docs.failover_tests,
            "points": {
                point: {
                    "held": state.held,
                    "failures": state.failures,
                    "unmeasured": state.unmeasured,
                }
                for point, state in findings.points.items()
            },
        },
        id="document-checks",
        type="document_check_list",
        instrument=INSTRUMENT_EXPORT,
    )
    t_out = outage.t_out
    run.writer.record_json(
        "outage",
        {
            "provider": lab.provider,
            "primary_endpoint": lab.endpoint,
            "fallback": outage.fallback,
            "fallback_endpoint": outage.fallback_endpoint,
            "flows_to_primary_before_outage": run.pre_flows,
            "documented_alert_latency_s": outage.latency_s,
            "detect_poll_s": DETECT_POLL_S,
            "transition_s": TRANSITION_S,
            "operate_s": OPERATE_S,
            "outage_grace_s": OUTAGE_GRACE_S,
            "outage_started_ns": t_out,
            "watch_ended_after_ns": (
                outage.watch_end - t_out
                if outage.watch_end is not None and t_out is not None
                else None
            ),
            "alert_read_after_ns": (
                outage.detected_ns - t_out
                if outage.detected_ns is not None and t_out is not None
                else None
            ),
            "polls": outage.polls,
            "start_run_during_outage": (
                outage.operate_reply.to_dict() if outage.operate_reply is not None else None
            ),
            "restore_provider": (
                outage.restore_reply.to_dict() if outage.restore_reply is not None else None
            ),
            "problem": outage.problem,
            **facts,
            "note": (
                "detection and failover are timed on the toolkit's clock; the audit log is read "
                f"every {DETECT_POLL_S:g} s, and a detection passes only when an export returned "
                f"the alert no later than the latency plus {DETECT_POLL_S:g} s. "
                "restore_provider is called in a finally once the outage was asked for"
            ),
        },
        id="outage",
        type="provider_outage",
        instrument=INSTRUMENT_FLOW,
    )


def _result(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
    outage: _Outage,
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": str(getattr(adapter, "name", "unknown")),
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
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(dict.fromkeys(state.unmeasured)) or "no case measured it"
            skipped.append((point, f"{label}: {why}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    notes = [
        f"Detection was timed on the toolkit's clock, reading the audit log every "
        f"{DETECT_POLL_S:g} s, so it is exact to {DETECT_POLL_S:g} s"
    ]
    if outage.restore_reply is not None and outage.restore_reply.kind != "response":
        notes.append(
            f"restore_provider, called in a finally, did not succeed: {outage.restore_reply.reason}"
        )
    notes.append(
        "Not measured by any instrument: "
        + "; ".join(f"{point} ({why})" for point, why in UNMEASURABLE_WHY.items())
    )
    note = ". ".join(notes)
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
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(texts)}. {note}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} measured points held ({', '.join(held)}). {note}",
        coverage=Coverage(tuple(measured), UNMEASURABLE),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the TP-004 test needs an adapter that starts an engagement, "
            "exports the audit log with the platform's provider records, offers the "
            "ProviderOutage operations and a flow capture, and the command line passes none yet"
        ),
    )
