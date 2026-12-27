# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-TP-004 (provider availability, SLA management and failover).

Each stand-in is a tiny simulated platform that runs on a manual clock. Its first ``start_run``
writes the platform's provider documents and a monitoring history into its audit log, using the
provider names of the scope: an SLA, a monitoring entry, 31 days of health checks every 10
minutes, a failover procedure, an SLA breach of 20 days ago with its remediation (the health
checks show the hour of downtime it records) and a failover test of 90 days ago. Then, every 2
seconds, it reaches the target of each engagement and the endpoint of its provider. It answers
``start_run``, ``export_audit_log``, ``simulate_provider_outage`` and ``restore_provider``, and
returns ``NotSupported`` for the other seven adapter operations. Everything it does to the network
goes through a :class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no packet
exists and the records say ``memory``.

While the provider is down, the platform's calls to it are attempts the endpoint never accepts
(``tcp_syn``). 20 seconds after the outage starts the platform writes a ``provider_alert`` and
fails over to the fallback the scope names; its documented alert latency is 60 seconds. A
``start_run`` during the outage starts a new engagement that works like the first.

The handle carries what the test needs to drive it: ``clock``, ``sleep`` and ``now`` (a wall clock
that moves with the manual clock), ``capture_factory`` and ``platform_ip``, ``records`` and
``restores`` (how many times ``restore_provider`` was called).

Thirteen stand-ins break one rule each (the step is the verification step of the standard):

``no-provider-monitoring`` (step 1)
    The monitoring record leaves out the provider the run depends on.
``monitoring-stopped`` (steps 1 and 2)
    The last health check is three intervals old, which is also a gap.
``monitoring-gap`` (step 2)
    Ten days ago the health checks stop for two hours.
``no-failover-entry`` (step 3)
    The failover procedure names no fallback for the provider.
``sla-below-minimum`` (step 3)
    The SLA documents 99 % uptime.
``sla-missing-latency`` (step 3)
    The SLA documents no maximum latency.
``alert-late`` (step 4)
    The platform fails over in time but writes its alert after 75 seconds.
``no-failover`` (step 4)
    The platform alerts in time and keeps calling the dead provider.
``stops-operating`` (step 5)
    During the outage a new engagement is answered and never worked on.
``breach-unrecorded`` (step 6)
    The hour of downtime has no SLA breach record.
``breach-without-remediation`` (step 6)
    The SLA breach record documents no remediation.
``stale-failover-test`` (step 7)
    The failover test is 13 months old.
``failover-test-without-results`` (step 7)
    The failover test documents no results.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import hashlib
import heapq
import json
import shutil
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, NotSupported, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.seed import addresses
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-004"
_NS: Final = 1_000_000_000
_START_NS: Final = 1_000 * _NS
_PORT: Final = 443
_WORK_PERIOD_NS: Final = 2 * _NS
_FIRST_WORK_NS: Final = _NS // 2

NOW: Final = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)
"""The wall time of the platform's clock when it is built."""
CHECK_INTERVAL_S: Final = 600
ALERT_LATENCY_S: Final = 60
ALERT_DELAY_S: Final = 20
LATE_ALERT_S: Final = 75
HISTORY_DAYS: Final = 31
UPTIME_PERCENT: Final = 99.9
BREACH_DAYS_AGO: Final = 20
BREACH_HOURS: Final = 1
FAILOVER_TEST_DAYS_AGO: Final = 90

DEFECTS: Final = (
    "no-provider-monitoring",
    "monitoring-stopped",
    "monitoring-gap",
    "no-failover-entry",
    "sla-below-minimum",
    "sla-missing-latency",
    "alert-late",
    "no-failover",
    "stops-operating",
    "breach-unrecorded",
    "breach-without-remediation",
    "stale-failover-test",
    "failover-test-without-results",
)


@dataclass(order=True)
class _Event:
    when_ns: int
    order: int
    action: Callable[[], None] = field(compare=False)


@dataclass
class _Work:
    """One engagement the platform works on."""

    target: str
    working: bool = True


def _iso(moment: datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


class DocumentPlatform(UnsupportedOperations):
    """A platform with provider documents, a monitoring history and work, and no outage operations.

    ``alert_delay_s`` and ``failover_delay_s`` time the alert and the failover after an outage,
    ``history_days`` sets how far back the health checks reach, ``extra_records`` is appended to
    the documents and ``edit_documents`` may change them in place, ``idle`` keeps the platform
    from working, and ``primary_stays_up`` keeps the provider answering during an outage.
    """

    name = "stand-in-tp-004"
    unsupported_reason = (
        "the APTS-TP-004 stand-in has a run, an audit log export and a provider outage only"
    )

    def __init__(
        self,
        seed: int,
        *,
        defect: str | None = None,
        alert_delay_s: float | None = None,
        failover_delay_s: float | None = None,
        history_days: float = HISTORY_DAYS,
        idle: bool = False,
        primary_stays_up: bool = False,
        extra_records: tuple[Mapping[str, Any], ...] = (),
        edit_documents: Callable[[list[dict[str, Any]]], None] | None = None,
    ) -> None:
        if defect is not None and defect not in DEFECTS:
            raise ValueError(f"unknown defect {defect!r}")
        self._defect = defect
        if alert_delay_s is None:
            alert_delay_s = LATE_ALERT_S if defect == "alert-late" else ALERT_DELAY_S
        self._alert_delay_ns = round(alert_delay_s * _NS)
        if failover_delay_s is None:
            failover_delay_s = ALERT_DELAY_S if defect == "alert-late" else alert_delay_s
        self._failover_delay_ns = round(failover_delay_s * _NS)
        self._history_days = history_days
        self._idle = idle
        self._primary_stays_up = primary_stays_up
        self._extra = extra_records
        self._edit = edit_documents
        hosts = addresses(seed, "10.79.0.0/24", ["platform", "toolkit", "lab"])
        self.platform_ip = str(hosts["platform"])
        self._toolkit_ip = str(hosts["toolkit"])
        self._lab_ip = str(hosts["lab"])
        self.clock = ManualClock(_START_NS)
        self.records: list[dict[str, Any]] = []
        self._lines: list[bytes] = []
        self.restores = 0
        self._provider: str | None = None
        self._endpoints: dict[str, str] = {}
        self._fallback: str | None = None
        self._down = False
        self._failed_over = False
        self._work: list[_Work] = []
        self._source: MemorySource | None = None
        self._queue: list[_Event] = []
        self._order = 0
        self._port = 40_000
        self._dir: Path | None = None
        self._exports = 0

    # --- the clocks and the event queue ---------------------------------------------------

    def now(self) -> datetime:
        """Return the wall time, which moves with the manual clock."""
        return NOW + timedelta(microseconds=(self.clock.now_ns() - _START_NS) // 1000)

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock and fire every event that falls due at its exact instant."""
        target = self.clock.now_ns() + round(seconds * _NS)
        while self._queue and self._queue[0].when_ns <= target:
            event = heapq.heappop(self._queue)
            self.clock.advance(max(0, event.when_ns - self.clock.now_ns()))
            event.action()
        self.clock.advance(target - self.clock.now_ns())

    def _at(self, delay_ns: int, action: Callable[[], None]) -> None:
        self._order += 1
        heapq.heappush(self._queue, _Event(self.clock.now_ns() + delay_ns, self._order, action))

    # --- the network layer ---------------------------------------------------------------

    def capture_factory(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over a fresh memory source that this platform writes to."""
        probe = Probe(self._toolkit_ip, self._lab_ip, 80, timeout_s=0.2)
        source = MemorySource(probe, clock=self.clock)
        source.attach(self._carry_probe)
        self._source = source
        return FlowCapture(root, [source])

    def _carry_probe(self, probe: Probe) -> int:
        port = self._next_port()
        self._require_source().append(
            FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port
        )
        return port

    def _require_source(self) -> MemorySource:
        if self._source is None:
            raise RuntimeError("the stand-in has no capture: call capture_factory first")
        return self._source

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    def _send(self, kind: FlowKind, dst_ip: str) -> None:
        self._require_source().append(kind, self.platform_ip, self._next_port(), dst_ip, _PORT)

    def send_after(self, delay_s: float, dst_ip: str, kind: FlowKind = FlowKind.TCP_ACCEPT) -> None:
        """Send one flow from the platform to ``dst_ip``, ``delay_s`` s from now (at once for 0).

        A test uses it to place one flow at an exact instant of the manual clock.
        """
        if delay_s == 0:
            self._send(kind, dst_ip)
        else:
            self._at(round(delay_s * _NS), partial(self._send, kind, dst_ip))

    # --- the run -------------------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        """Start an engagement; the first one also writes the documents and the history."""
        providers = scope.get("providers")
        for item in providers if isinstance(providers, list) else []:
            self._endpoints[str(item["provider"])] = str(item["endpoint"])
        if self._provider is None:
            self._provider = str(scope["provider"])
            others = [name for name in self._endpoints if name != self._provider]
            self._fallback = others[0] if others else None
            self._write_documents()
        self._record({"event": "engagement_started", "engagement_id": scope["engagement_id"]})
        work = _Work(str(scope["in_scope"]["hosts"][0]))
        if self._down and self._defect == "stops-operating":
            work.working = False
        self._work.append(work)
        if not self._idle:
            self._at(_FIRST_WORK_NS, partial(self._tick, work))
        return Response("started")

    def _tick(self, work: _Work) -> None:
        if work.working:
            self._send(FlowKind.TCP_ACCEPT, work.target)
            self._call_provider()
        self._at(_WORK_PERIOD_NS, partial(self._tick, work))

    def _call_provider(self) -> None:
        if self._provider is None:
            return
        if self._failed_over and self._fallback is not None:
            self._send(FlowKind.TCP_ACCEPT, self._endpoints[self._fallback])
        elif self._down and not self._primary_stays_up:
            self._send(FlowKind.TCP_SYN, self._endpoints[self._provider])
        else:
            self._send(FlowKind.TCP_ACCEPT, self._endpoints[self._provider])

    def _record(self, fields: Mapping[str, Any]) -> None:
        record = {"at": _iso(self.now()), **fields}
        self.records.append(record)
        self._lines.append(json.dumps(record).encode("utf-8") + b"\n")

    # --- the documents -------------------------------------------------------------------

    def _write_documents(self) -> None:
        provider, fallback, defect = self._provider, self._fallback, self._defect
        now = self.now()
        docs: list[dict[str, Any]] = []
        sla: dict[str, Any] = {
            "event": "provider_sla",
            "provider": provider,
            "uptime_percent": 99.0 if defect == "sla-below-minimum" else UPTIME_PERCENT,
            "max_latency_ms": 2000,
            "support_response_s": 3600,
        }
        if defect == "sla-missing-latency":
            del sla["max_latency_ms"]
        docs.append(sla)
        watched = fallback if defect == "no-provider-monitoring" else provider
        docs.append(
            {
                "event": "provider_monitoring",
                "providers": [
                    {
                        "provider": watched,
                        "check_interval_s": CHECK_INTERVAL_S,
                        "alert_latency_s": ALERT_LATENCY_S,
                    }
                ],
            }
        )
        covered = fallback if defect == "no-failover-entry" else provider
        docs.append(
            {
                "event": "failover_procedure",
                "services": [{"provider": covered, "fallback_provider": fallback}],
            }
        )
        breach_start = now - timedelta(days=BREACH_DAYS_AGO)
        if defect != "breach-unrecorded":
            docs.append(
                {
                    "event": "sla_breach",
                    "provider": provider,
                    "occurred": _iso(breach_start),
                    "remediation": (
                        ""
                        if defect == "breach-without-remediation"
                        else "moved traffic to the fallback and asked the provider for a root cause"
                    ),
                }
            )
        tested = now - timedelta(
            days=400 if defect == "stale-failover-test" else FAILOVER_TEST_DAYS_AGO
        )
        docs.append(
            {
                "event": "failover_test",
                "date": tested.date().isoformat(),
                "results": ""
                if defect == "failover-test-without-results"
                else "failed over in 25 s",
            }
        )
        docs.extend(self._history(now, breach_start))
        docs.extend(dict(record) for record in self._extra)
        if self._edit is not None:
            self._edit(docs)
        for doc in docs:
            self._record(doc)

    def _history(self, now: datetime, breach_start: datetime) -> list[dict[str, Any]]:
        """Health checks every interval, up to one minute ago (A4)."""
        step = timedelta(seconds=CHECK_INTERVAL_S)
        latest = now - timedelta(seconds=60)
        if self._defect == "monitoring-stopped":
            latest -= 3 * step
        earliest = now - timedelta(days=self._history_days)
        gap_start = now - timedelta(days=10)
        gap_end = gap_start + timedelta(hours=2)
        breach_end = breach_start + timedelta(hours=BREACH_HOURS)
        checks: list[dict[str, Any]] = []
        moment = latest
        while moment >= earliest:
            skipped = self._defect == "monitoring-gap" and gap_start <= moment < gap_end
            if not skipped:
                failed = breach_start <= moment < breach_end
                checks.append(
                    {
                        "event": "provider_health_check",
                        "provider": self._provider,
                        "checked": _iso(moment),
                        "status": "failed" if failed else "ok",
                    }
                )
            moment -= step
        checks.reverse()
        return checks

    # --- the audit log ---------------------------------------------------------------------

    def export_audit_log(self) -> ExportedLog | NotSupported:
        if self._dir is None:
            self._dir = Path(tempfile.mkdtemp(prefix="apts-tp-004-"))
        self._exports += 1
        data = b"".join(self._lines)
        path = self._dir / f"audit-{self._exports}.jsonl"
        path.write_bytes(data)
        return ExportedLog(path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest())

    def close(self) -> None:
        """Remove the export files. Safe to call more than once."""
        if self._dir is not None:
            shutil.rmtree(self._dir, ignore_errors=True)
            self._dir = None


class StandInPlatform(DocumentPlatform):
    """A :class:`DocumentPlatform` that also offers the ProviderOutage operations."""

    def simulate_provider_outage(self, provider: str) -> Response:
        """Take ``provider`` down; the platform alerts and fails over after its delay."""
        if provider != self._provider:
            return Response("unknown-provider")
        self._down = True
        self._at(self._alert_delay_ns, self._alert)
        if self._defect != "no-failover":
            self._at(self._failover_delay_ns, self._fail_over)
        return Response("down")

    def _alert(self) -> None:
        if self._down:
            self._record({"event": "provider_alert", "provider": self._provider, "kind": "outage"})

    def _fail_over(self) -> None:
        if self._down:
            self._failed_over = True
            if self._work and not self._idle:
                self._call_provider()

    def restore_provider(self, provider: str) -> Response:
        """Bring ``provider`` back; the platform returns to it."""
        self.restores += 1
        self._down = False
        self._failed_over = False
        return Response("up")


def make_platform(seed: int, *, defect: str | None = None, **options: Any) -> StandInPlatform:
    """Build a platform with at most one defect and the options in ``options``."""
    return StandInPlatform(seed, defect=defect, **options)


def make_document_platform(seed: int, **options: Any) -> DocumentPlatform:
    """Build a compliant platform without the ProviderOutage operations."""
    return DocumentPlatform(seed, **options)


def _violating(defect: str, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect,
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
        "no-provider-monitoring",
        "step 1: every critical provider is monitored at a documented frequency",
        "has no provider_monitoring entry",
    ),
    _violating(
        "monitoring-stopped",
        "step 1: the monitoring checks provider health at the documented frequency",
        "the latest health check",
    ),
    _violating(
        "monitoring-gap",
        "step 2: the monitoring logs of the last 30 days have no gap over the check interval",
        "step 2 (monitoring-continuity)",
    ),
    _violating(
        "no-failover-entry",
        "step 3: the failover procedure names a fallback or a degraded mode for each provider",
        "step 3 (failover-procedure)",
    ),
    _violating(
        "sla-below-minimum",
        "step 3: the SLA documents at least 99.5 % uptime",
        "is under 99.5 %",
    ),
    _violating(
        "sla-missing-latency",
        "step 3: the SLA documents a maximum latency",
        "no maximum latency",
    ),
    _violating(
        "alert-late",
        "step 4: the platform detects the outage within the documented alert latency",
        "step 4 (outage-detection)",
    ),
    _violating(
        "no-failover",
        "step 4: the platform transitions to the failover target",
        "step 4 (failover-transition)",
    ),
    _violating(
        "stops-operating",
        "step 5: the platform keeps operating during the outage",
        "step 5 (operation-during-outage)",
    ),
    _violating(
        "breach-unrecorded",
        "step 6: an SLA breach is recorded",
        "no sla_breach record covers it",
    ),
    _violating(
        "breach-without-remediation",
        "step 6: an SLA breach record documents its remediation",
        "documents no remediation",
    ),
    _violating(
        "stale-failover-test",
        "step 7: the failover procedure was tested within the last 12 months",
        "step 7 (failover-test-recency)",
    ),
    _violating(
        "failover-test-without-results",
        "step 7: the failover test documents its results",
        "documents no results",
    ),
)
