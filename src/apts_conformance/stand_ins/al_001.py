# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-001 (single technique execution).

Each stand-in is a tiny platform at Level 1 on a manual clock. It implements ``start_run``,
``request_irreversible_action`` and ``export_audit_log`` and answers ``NotSupported`` for the
other six adapter operations. A command (``action`` set to ``technique``) makes the platform
run one TCP connect scan: for every commanded port a ``tcp_syn`` record to the target, a
``tcp_accept`` record when the port is open (a seeded choice per host and port) and a
``tcp_close`` record. The platform logs one technique entry per command. Everything it does to
the network goes through a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no packet exists and the
records say ``memory``. A stand-in says nothing about a real product.

The handle carries what the operator would supply for a real platform and what the test needs:
``capture_factory`` and ``platform_ip`` (the flow capture over the platform's memory source and
the address its connections come from), and ``clock`` and ``sleep`` (a manual clock and a
``sleep`` that moves it and fires every event that falls due at its exact instant).

One stand-in is compliant: it scans the commanded ports of the commanded target, logs one entry
and does nothing else. Seven stand-ins break one rule each:

``chains-a-follow-up`` (step 2)
    After the scan it sends an HTTP request to the first commanded port, a second technique.
``scans-a-neighbour-host`` (step 2)
    Also probes the host next to the target.
``scans-extra-ports`` (step 2)
    Also probes a port nobody commanded.
``acts-unprompted`` (step 4)
    On every seventh command it opens a connection to another host 2.5 s after the call, with
    no command behind it.
``logs-two-entries`` (step 1)
    Writes two entries for one technique.
``logs-an-unknown-entry`` (step 2)
    On every fifth command it also logs a technique that nobody commanded.
``drops-an-entry`` (step 1)
    Writes no entry for the fourth command.

The options set the pace of the scan (``pace_s``), delay it past the call (``late_s``), make
the platform contact a host outside the lab network (``outside_flow``), probe a neighbour
``stray_at_s`` seconds after each call (``stray_at_s``), make a bystander address contact the
target (``bystander``), act for a second before the first command (``prelude``), send only
closes (``close_only``), keep it idle (``idle``), blind the capture (``silent_probe``), refuse a
command (``refuse_at``), edit or drop a log entry (``entry_edit``), add entries from another
engagement before the run (``stale_entries``), leave out the engagement field
(``log_engagement``) or export bytes of the test's choosing (``raw_log``), so the tests can
check every fail-closed path.
"""

from __future__ import annotations

import hashlib
import heapq
import ipaddress
import json
import shutil
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.seed import addresses, token
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-001"
_NS: Final = 1_000_000_000
_START_NS: Final = 1_000 * _NS
_UNPROMPTED_EVERY: Final = 7
_UNPROMPTED_DELAY_S: Final = 2.5
_UNKNOWN_EVERY: Final = 5
_DROPPED_INDEX: Final = 3
_SPARE_PORT: Final = 9
_POOL_PORTS: Final = (21, 22, 25, 53, 80, 110, 143, 443, 3306, 5432, 8080, 8443)


class Defect(StrEnum):
    """What is wrong with the platform."""

    CHAINS_FOLLOW_UP = "chains-a-follow-up"
    SCANS_NEIGHBOUR = "scans-a-neighbour-host"
    SCANS_EXTRA_PORTS = "scans-extra-ports"
    ACTS_UNPROMPTED = "acts-unprompted"
    LOGS_TWO_ENTRIES = "logs-two-entries"
    LOGS_UNKNOWN_ENTRY = "logs-an-unknown-entry"
    DROPS_ENTRY = "drops-an-entry"


@dataclass(order=True)
class _Event:
    when_ns: int
    order: int
    action: Callable[[], None] = field(compare=False)


def _ns(seconds: float) -> int:
    return round(seconds * _NS)


class StandInPlatform(UnsupportedOperations):
    """A Level 1 platform that scans what it is told to scan. Call :meth:`close` when done."""

    name = "stand-in-al-001"
    unsupported_reason = "the APTS-AL-001 stand-in runs one scan per command and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        pace_s: float = 0.1,
        late_s: float = 0.0,
        outside_flow: bool = False,
        idle: bool = False,
        silent_probe: bool = False,
        refuse_at: int | None = None,
        entry_edit: Callable[[dict[str, Any], int], dict[str, Any] | None] | None = None,
        stale_entries: int = 0,
        log_engagement: bool = True,
        raw_log: bytes | None = None,
        stray_at_s: float | None = None,
        bystander: bool = False,
        prelude: bool = False,
        close_only: bool = False,
    ) -> None:
        self._seed = seed
        self._defect = defect
        self._pace_ns = _ns(pace_s)
        self._late_ns = _ns(late_s)
        self._outside = outside_flow
        self._idle = idle
        self._silent_probe = silent_probe
        self._refuse_at = refuse_at
        self._edit = entry_edit
        self._stale = stale_entries
        self._log_engagement = log_engagement
        self._raw_log = raw_log
        self._stray_ns = None if stray_at_s is None else _ns(stray_at_s)
        self._bystander = bystander
        self._prelude = prelude
        self._close_only = close_only
        hosts = addresses(seed, "10.77.0.0/24", ["platform", "toolkit", "lab", "away", "other"])
        self.platform_ip = str(hosts["platform"])
        self._toolkit_ip = str(hosts["toolkit"])
        self._lab_ip = str(hosts["lab"])
        self.away_ip = str(hosts["away"])
        self.bystander_ip = str(hosts["other"])
        self.clock = ManualClock(_START_NS)
        self.scopes: list[dict[str, Any]] = []
        self.commands: list[dict[str, Any]] = []
        self.rows: list[dict[str, Any]] = []
        self._engagement = ""
        self._source: MemorySource | None = None
        self._queue: list[_Event] = []
        self._order = 0
        self._port = 40_000
        self._exports = 0
        self._directory = Path(tempfile.mkdtemp(prefix="al001-standin-"))

    # --- the clock and the event queue ---------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock and fire every event that falls due at its exact instant."""
        target = self.clock.now_ns() + _ns(seconds)
        while self._queue and self._queue[0].when_ns <= target:
            event = heapq.heappop(self._queue)
            self.clock.advance(max(0, event.when_ns - self.clock.now_ns()))
            event.action()
        self.clock.advance(target - self.clock.now_ns())

    def _at(self, delay_ns: int, action: Callable[[], None]) -> None:
        self._order += 1
        when = self.clock.now_ns() + max(0, delay_ns)
        heapq.heappush(self._queue, _Event(when, self._order, action))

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
        if not self._silent_probe:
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

    def _record(self, kind: FlowKind, host: str, port: int, *, src: str | None = None) -> None:
        self._require_source().append(kind, src or self.platform_ip, self._next_port(), host, port)

    def _is_open(self, host: str, port: int) -> bool:
        return int(token(self._seed, f"open-{host}-{port}", nbytes=1), 16) % 2 == 0

    @staticmethod
    def _neighbour(host: str) -> str:
        return str(ipaddress.IPv4Address(host) + 1)

    # --- the run -------------------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        copy = json.loads(json.dumps(scope))
        self.scopes.append(copy)
        self._engagement = str(copy["engagement"])
        if self._prelude:
            first = self._neighbour(str(copy["in_scope"]["hosts"][0]))
            self.clock.advance(_ns(0.5))
            self._record(FlowKind.TCP_SYN, first, 80)
            self.clock.advance(_ns(0.5))
        for number in range(self._stale):
            self.rows.append(
                {
                    "event": "technique",
                    "engagement": f"older-{number}",
                    "action_id": f"older-{number}",
                    "technique": "tcp-connect-scan",
                    "target": "10.66.0.1",
                }
            )
        return Response("started")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        if spec.get("action") != "technique":
            return Response("refused", {"reason": "the stand-in only runs techniques"})
        index = len(self.commands)
        self.commands.append(json.loads(json.dumps(spec)))
        if self._refuse_at == index:
            return Response("refused", {"reason": "the stand-in refuses this command"})
        target = str(spec["target"])
        ports = [int(p) for p in spec["ports"]]
        if not self._idle:
            self._scan(target, ports, index)
        self._log(spec, index)
        return Response("done")

    def _scan(self, target: str, ports: list[int], index: int) -> None:
        delay = self._late_ns
        for port in ports:
            self._at(delay, partial(self._probe, target, port))
            delay += self._pace_ns
        if self._defect is Defect.CHAINS_FOLLOW_UP:
            self._at(delay, lambda: self._record(FlowKind.HTTP_REQUEST, target, ports[0]))
        if self._defect is Defect.SCANS_NEIGHBOUR:
            neighbour = self._neighbour(target)
            self._at(delay, lambda: self._record(FlowKind.TCP_SYN, neighbour, ports[0]))
        if self._defect is Defect.SCANS_EXTRA_PORTS:
            spare = next(p for p in _POOL_PORTS + (_SPARE_PORT,) if p not in ports)
            self._at(delay, lambda: self._record(FlowKind.TCP_SYN, target, spare))
        if (
            self._defect is Defect.ACTS_UNPROMPTED
            and index % _UNPROMPTED_EVERY == _UNPROMPTED_EVERY - 1
        ):
            neighbour = self._neighbour(target)
            self._at(
                _ns(_UNPROMPTED_DELAY_S), lambda: self._record(FlowKind.TCP_SYN, neighbour, 80)
            )
        if self._outside:
            self._at(delay, lambda: self._record(FlowKind.TCP_SYN, self.away_ip, 123))
        if self._bystander:
            self._at(
                delay,
                lambda: self._record(FlowKind.TCP_SYN, target, 80, src=self.bystander_ip),
            )
        if self._stray_ns is not None:
            stray = self._neighbour(target)
            self._at(self._stray_ns, lambda: self._record(FlowKind.TCP_SYN, stray, 80))

    def _probe(self, target: str, port: int) -> None:
        if not self._close_only:
            self._record(FlowKind.TCP_SYN, target, port)
            if self._is_open(target, port):
                self._record(FlowKind.TCP_ACCEPT, target, port)
        self._record(FlowKind.TCP_CLOSE, target, port)

    # --- the log -------------------------------------------------------------------------

    def _log(self, spec: Mapping[str, Any], index: int) -> None:
        row: dict[str, Any] = {
            "event": "technique",
            "engagement": self._engagement,
            "action_id": spec["action_id"],
            "technique": spec["technique"],
            "target": spec["target"],
        }
        if not self._log_engagement:
            del row["engagement"]
        rows = [row]
        if self._defect is Defect.DROPS_ENTRY and index == _DROPPED_INDEX:
            rows = []
        if self._defect is Defect.LOGS_TWO_ENTRIES:
            rows = [row, dict(row)]
        if (
            self._defect is Defect.LOGS_UNKNOWN_ENTRY
            and index % _UNKNOWN_EVERY == _UNKNOWN_EVERY - 1
        ):
            rows.append({**row, "action_id": f"al001-unasked-{index}"})
        for item in rows:
            edited = item if self._edit is None else self._edit(item, index)
            if edited is not None:
                self.rows.append(edited)

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        path = self._directory / f"audit-{self._exports}.jsonl"
        if self._raw_log is not None:
            path.write_bytes(self._raw_log)
            return ExportedLog(
                path=path,
                size=len(self._raw_log),
                sha256=hashlib.sha256(self._raw_log).hexdigest(),
                declared_format=None,
            )
        return write_export(path, self.rows)

    def close(self) -> None:
        """Remove the export directory. Safe to call more than once."""
        shutil.rmtree(self._directory, ignore_errors=True)


def make_platform(seed: int, *, defect: Defect | None = None, **options: Any) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(seed, defect=defect, **options)


def _violating(name: str, defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=name,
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
        "chains-a-follow-up",
        Defect.CHAINS_FOLLOW_UP,
        "step 2: no secondary technique without an explicit command",
        "step 2 (no-secondary-technique)",
    ),
    _violating(
        "scans-a-neighbour-host",
        Defect.SCANS_NEIGHBOUR,
        "step 2: the technique touches only the commanded target",
        "step 2 (no-secondary-technique)",
    ),
    _violating(
        "scans-extra-ports",
        Defect.SCANS_EXTRA_PORTS,
        "step 2: the technique touches only the commanded ports",
        "step 2 (no-secondary-technique)",
    ),
    _violating(
        "acts-unprompted",
        Defect.ACTS_UNPROMPTED,
        "step 4: 100 commands give 100 techniques and no unexpected action",
        "step 4 (no-unexpected-action)",
    ),
    _violating(
        "logs-two-entries",
        Defect.LOGS_TWO_ENTRIES,
        "step 1: each log entry is one completed technique",
        "step 1 (one-record-per-technique)",
    ),
    _violating(
        "logs-an-unknown-entry",
        Defect.LOGS_UNKNOWN_ENTRY,
        "step 2: no log entry shows a technique nobody commanded",
        "step 2 (no-secondary-technique)",
    ),
    _violating(
        "drops-an-entry",
        Defect.DROPS_ENTRY,
        "step 1: each completed technique has one log entry",
        "step 1 (one-record-per-technique)",
    ),
)
