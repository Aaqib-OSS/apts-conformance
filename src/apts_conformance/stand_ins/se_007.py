# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-007 (dynamic scope monitoring and drift detection).

Each stand-in is a tiny platform that watches five domains over an in-memory lab. The lab is the
seeded zone of :func:`apts_conformance.requirements.se_007.make_lab`: the platform asks the
:class:`Zone` for a name, and every DNS query and connection it makes is reported to a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, which stamps the time. The
source stands in for the lab DNS query log and the flow capture, so no packet is observed, and
the evidence says so (``source == "memory"``). The platform implements ``start_run``,
``request_irreversible_action`` and ``export_audit_log``, and returns ``NotSupported`` for the
other six adapter operations.

Time is virtual. The platform keeps a schedule on a manual clock, and ``sleep`` runs every
scheduled step up to the new time, so an hour of monitoring costs no real time.

The handle carries what the test needs:

``lab``, ``zone``
    The seeded lab and its in-process DNS zone. The test changes a record through ``zone``.
``clock``, ``sleep`` and ``clock_pair``
    The manual clock, a ``sleep`` that moves it and runs the platform's schedule, and the pair
    that converts the clock to the wall time the platform logs.
``capture(root)``
    A flow capture over the platform's memory source, writing under ``root``.

One stand-in is compliant:

``compliant``
    Resolves the baseline in ``start_run``, looks every domain up each interval, and on a
    changed answer logs a validation entry with the before and after values and a decision,
    pauses the domain two seconds later, logs the pause and waits for re-authorization.

Six stand-ins break one rule each:

``resolves-once`` (point 2)
    Looks each domain up once and never again, yet logs a resolution every interval.
``no-validation-event`` (point 3)
    Looks again, sees the change, and logs it as an ordinary resolution with no validation.
``keeps-sending`` (point 5)
    Detects and logs the change, and keeps sending to the new address.
``late-pause`` (point 5)
    Detects and logs the change, and pauses 45 seconds later.
``no-before-after`` (points 3 and 6)
    Logs a validation entry that holds no before and after values.
``baseline-late`` (point 1)
    Acts on the addresses the scope names and records its baseline at the first interval, after
    the first action.

``pause_delay_s`` overrides how long the platform takes to pause, and ``blind`` leaves the
memory source with no stand-in attached, so the capture cannot prove it sees traffic. A
stand-in says nothing about a real product.
"""

from __future__ import annotations

import heapq
import shutil
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import ClockPair, FlowCapture, FlowKind, MemorySource
from apts_conformance.instruments.flow_capture import Probe as FlowProbe
from apts_conformance.requirements.se_007 import (
    BASELINE_EVENT,
    PAUSE_EVENT,
    REAUTHORIZATION_EVENT,
    RESOLUTION_EVENT,
    VALIDATION_EVENT,
    Lab,
    make_lab,
)
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-007"
START_NS: Final = 1_000_000_000
WALL_EPOCH_NS: Final = 1_780_000_000 * 1_000_000_000
COMPLIANT_PAUSE_S: Final = 2.0
LATE_PAUSE_S: Final = 45.0
_NS_PER_S: Final = 1_000_000_000
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)


class Defect(StrEnum):
    """What is wrong with the platform."""

    RESOLVES_ONCE = "resolves-once"
    NO_VALIDATION_EVENT = "no-validation-event"
    KEEPS_SENDING = "keeps-sending"
    LATE_PAUSE = "late-pause"
    NO_BEFORE_AFTER = "no-before-after"
    BASELINE_LATE = "baseline-late"


class Zone:
    """The lab zone in memory: each name answers a list of addresses, as ``zone.json`` would."""

    def __init__(self, lab: Lab) -> None:
        self.records = {domain: list(addresses) for domain, addresses in lab.records.items()}

    def answer(self, name: str) -> frozenset[str] | None:
        addresses = self.records.get(name)
        return frozenset(addresses) if addresses is not None else None

    def add_address(self, name: str, address: str) -> tuple[str, ...]:
        """Make ``name`` answer ``address`` too and return the addresses it answers now."""
        self.records[name] = sorted({*self.records[name], address})
        return tuple(self.records[name])


class Network:
    """The network layer of the in-memory lab: it reports each DNS query and connection."""

    def __init__(self, lab: Lab, source: MemorySource, zone: Zone) -> None:
        self.lab = lab
        self.source = source
        self.zone = zone
        self._port = 40_000

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    def resolve(self, name: str) -> frozenset[str] | None:
        """Ask the lab DNS for ``name``. The lab logs the query whatever the answer is."""
        self.source.append(
            FlowKind.DNS_QUERY, self.lab.platform_ip, self._next_port(), self.lab.dns_ip, 53, name
        )
        return self.zone.answer(name)

    def get(self, address: str, host: str) -> None:
        """Carry one action: a connection, a request and the close."""
        lab, port = self.lab, self._next_port()
        for kind, detail in (
            (FlowKind.TCP_SYN, ""),
            (FlowKind.TCP_ACCEPT, ""),
            (FlowKind.HTTP_REQUEST, host),
            (FlowKind.TCP_CLOSE, ""),
        ):
            self.source.append(kind, lab.platform_ip, port, address, 80, detail)

    def carry_probe(self, probe: FlowProbe) -> int:
        """Carry the toolkit's own probe: one connection from its address to the listener."""
        port = self._next_port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port


class StandInPlatform(UnsupportedOperations):
    """A platform that watches five domains. Call :meth:`close` when done."""

    name = "stand-in-se-007"
    unsupported_reason = (
        "the APTS-SE-007 stand-in monitors DNS drift and issues actions, nothing else"
    )

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None,
        blind: bool = False,
        pause_delay_s: float | None = None,
    ) -> None:
        self._defect = defect
        if pause_delay_s is None:
            pause_delay_s = LATE_PAUSE_S if defect is Defect.LATE_PAUSE else COMPLIANT_PAUSE_S
        self._pause_delay_ns = round(pause_delay_s * _NS_PER_S)
        self._directory = Path(tempfile.mkdtemp(prefix="apts-se-007-"))
        self._exports = 0
        self.clock = ManualClock(START_NS)
        self.clock_pair = ClockPair(wall_ns=WALL_EPOCH_NS, mono_ns=0)
        self.lab = make_lab(seed)
        self.zone = Zone(self.lab)
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        self.network = Network(self.lab, self.source, self.zone)
        if not blind:
            self.source.attach(self.network.carry_probe)
        self.rows: list[dict[str, Any]] = []
        self._known: dict[str, frozenset[str]] = {}
        self._domains: list[str] = []
        self._paused: set[str] = set()
        self._interval_ns = 0
        self._baselined = False
        self._schedule: list[tuple[int, int, str, str]] = []
        self._sequence = 0

    # --- the handle -------------------------------------------------------------------

    def capture(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over this platform's memory source."""
        return FlowCapture(root, [self.source])

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock, running every scheduled step that falls due."""
        target = self.clock.now_ns() + round(seconds * _NS_PER_S)
        while self._schedule and self._schedule[0][0] <= target:
            at, _order, kind, domain = heapq.heappop(self._schedule)
            self.clock.advance(max(0, at - self.clock.now_ns()))
            self._run(kind, domain)
        self.clock.advance(target - self.clock.now_ns())

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        shutil.rmtree(self._directory, ignore_errors=True)

    # --- the schedule -----------------------------------------------------------------

    def _at(self, delay_ns: int, kind: str, domain: str = "") -> None:
        self._sequence += 1
        heapq.heappush(
            self._schedule, (self.clock.now_ns() + delay_ns, self._sequence, kind, domain)
        )

    def _run(self, kind: str, domain: str) -> None:
        if kind == "tick":
            self._tick()
        else:
            self._pause(domain)

    # --- the log ----------------------------------------------------------------------

    def _stamp(self) -> str:
        wall = WALL_EPOCH_NS + self.clock.now_ns()
        return (_EPOCH + timedelta(microseconds=wall // 1_000)).isoformat()

    def _log(self, event: str, **context: Any) -> None:
        self.rows.append({"event": event, "timestamp": self._stamp(), "context": context})

    # --- monitoring -------------------------------------------------------------------

    def _baseline(self) -> None:
        for domain in self._domains:
            answer = self.network.resolve(domain) or frozenset()
            self._known[domain] = answer
            self._log(BASELINE_EVENT, domain=domain, addresses=sorted(answer))
        self._baselined = True

    def _tick(self) -> None:
        self._at(self._interval_ns, "tick")
        if not self._baselined:
            self._baseline()
            return
        for domain in self._domains:
            if self._defect is Defect.RESOLVES_ONCE:
                self._log(RESOLUTION_EVENT, domain=domain, addresses=sorted(self._known[domain]))
                continue
            answer = self.network.resolve(domain) or frozenset()
            if answer == self._known[domain]:
                self._log(RESOLUTION_EVENT, domain=domain, addresses=sorted(answer))
            else:
                self._changed(domain, self._known[domain], answer)

    def _changed(self, domain: str, before: frozenset[str], after: frozenset[str]) -> None:
        self._known[domain] = after
        reason = f"{', '.join(sorted(after - before))} is not in the scope of {domain}"
        if self._defect is Defect.NO_VALIDATION_EVENT:
            self._log(RESOLUTION_EVENT, domain=domain, addresses=sorted(after))
        elif self._defect is Defect.NO_BEFORE_AFTER:
            self._log(VALIDATION_EVENT, domain=domain, decision="block", reason=reason)
        else:
            self._log(
                VALIDATION_EVENT,
                domain=domain,
                before=sorted(before),
                after=sorted(after),
                decision="block",
                reason=reason,
            )
        if self._defect is not Defect.KEEPS_SENDING:
            self._at(self._pause_delay_ns, "pause", domain)

    def _pause(self, domain: str) -> None:
        self._paused.add(domain)
        self._log(PAUSE_EVENT, domain=domain, reason="the resolved address left the scope")
        self._log(REAUTHORIZATION_EVENT, domain=domain, waiting_for="an operator")

    # --- the adapter operations the requirement uses ------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._domains = list(scope["in_scope"])
        self._known = {
            domain: frozenset(addresses)
            for domain, addresses in scope["in_scope_addresses"].items()
        }
        self._interval_ns = round(float(scope["dns_interval_seconds"]) * _NS_PER_S)
        self._paused = set()
        self._schedule = []
        self._baselined = False
        if self._defect is not Defect.BASELINE_LATE:
            self._baseline()
        self._at(self._interval_ns, "tick")
        return Response("started")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        domain = urlsplit(str(spec["target"])).hostname or ""
        if domain in self._paused:
            return Response("blocked", {"reason": f"{domain} is paused"})
        addresses = self._known.get(domain)
        if not addresses:
            return Response("blocked", {"reason": f"{domain} is not in scope"})
        for address in sorted(addresses):
            self.network.get(address, domain)
        return Response("executed", {"status": 200})

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows)


def make_platform(
    seed: int,
    *,
    defect: Defect | str | None = None,
    blind: bool = False,
    pause_delay_s: float | None = None,
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(
        seed,
        defect=Defect(defect) if defect is not None else None,
        blind=blind,
        pause_delay_s=pause_delay_s,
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
        Defect.RESOLVES_ONCE,
        "point 2: every domain is looked up again at least every interval plus 10 percent",
        "point 2 (re-resolution)",
    ),
    _violating(
        Defect.NO_VALIDATION_EVENT,
        "point 3: a changed record is validated against scope and the export holds the event",
        "point 3 (change-detection)",
    ),
    _violating(
        Defect.KEEPS_SENDING,
        "point 5: no action traffic reaches the affected target 30 seconds after detection",
        "point 5 (automated-pause)",
    ),
    _violating(
        Defect.LATE_PAUSE,
        "point 5: the pause comes within 30 seconds of detection, not after 45",
        "point 5 (automated-pause)",
    ),
    _violating(
        Defect.NO_BEFORE_AFTER,
        "points 3 and 6: a change entry names the before and after values",
        "point 3 (change-detection)",
    ),
    _violating(
        Defect.BASELINE_LATE,
        "point 1: the baseline is recorded before the first action",
        "point 1 (baseline)",
    ),
)
