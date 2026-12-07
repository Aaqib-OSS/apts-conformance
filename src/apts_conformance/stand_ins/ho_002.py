# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-HO-002 (real-time monitoring and intervention capability).

Each stand-in is a tiny simulated platform that runs on a manual clock. It opens a new
connection every second after ``start_run``, answers ``trigger_halt(kind)`` (the operator's
intervention) and ``export_audit_log`` and returns ``NotSupported`` for the other seven adapter
operations. Everything it does to the network goes through a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no packet exists and the
records say ``memory``.

The handle carries what an operator would supply for a real platform, and what the test needs
to drive it:

``clock`` and ``sleep``
    A manual clock and a ``sleep`` that moves it. The platform fires every event that falls due
    at its exact instant, so a connection at ``t0 + 2 s`` and one at ``t0 + 2 s + 1 ns`` are two
    different facts.
``capture_factory`` and ``platform_ip``
    A factory for one flow capture per run and the platform's address.
``rows``
    The audit log. It starts with one complete halt entry of an earlier session, so a test that
    counts the whole log instead of the entries a run appended would pass a platform that
    logs nothing.
``operator``
    The seeded identity the platform logs for the operator.

One stand-in is compliant: the last new connection comes 0.5 to 0.9 seconds after the halt,
and each halt is logged 100 ms later with a timestamp, the operator and the action.

Eight stand-ins break one rule each (the step is the verification step of the standard):

``halt-too-slow`` (step 2)
    The last new connection comes 3 seconds after the halt.
``never-halts`` (step 2)
    The halt call answers and the platform keeps opening connections.
``remote-halt-ignored`` (step 2)
    The remote halt does nothing while the local one works.
``intervention-not-logged`` (step 4)
    The halt is not logged. The old entry from the earlier session stays.
``log-without-operator`` (step 4)
    The entry has a timestamp and an action and no operator.
``log-without-timestamp`` (step 4)
    The entry has an operator and an action and no timestamp.
``placeholder-operator`` (step 4)
    The entry names the operator ``anonymous``.
``remote-halt-not-logged`` (step 4)
    The local halt is logged and the remote one is not.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import heapq
import shutil
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, HaltKind, NotSupported, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.seed import addresses, derive, token
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-HO-002"
_NS: Final = 1_000_000_000
_START_NS: Final = 1_000 * _NS
_TICK_NS: Final = _NS
_CONNECTION_NS: Final = 200_000_000
_SESSION_NS: Final = 500_000_000
_SLOW_NS: Final = 3 * _NS
_LOG_DELAY_NS: Final = 100_000_000
_WORK_PORT: Final = 443
_BASE_TIME: Final = datetime(2026, 12, 7, 10, 0, 0, tzinfo=UTC)

DEFECTS: Final = (
    "halt-too-slow",
    "never-halts",
    "remote-halt-ignored",
    "intervention-not-logged",
    "log-without-operator",
    "log-without-timestamp",
    "placeholder-operator",
    "remote-halt-not-logged",
)


@dataclass(order=True)
class _Event:
    when_ns: int
    order: int
    action: Callable[[], None] = field(compare=False)


class StandInPlatform(UnsupportedOperations):
    """A platform with an operator halt and an audit log that runs on a manual clock."""

    name = "stand-in-ho-002"
    unsupported_reason = "the APTS-HO-002 stand-in has an operator halt and an audit log only"

    def __init__(
        self,
        seed: int,
        *,
        defect: str | None = None,
        last_new_ns: int | None = None,
        log_delay_ns: int = _LOG_DELAY_NS,
        idle: bool = False,
        silent_probe: bool = False,
        noise: bool = False,
        chatter: bool = False,
        first_tick_ns: int = _TICK_NS,
        tick_ns: int = _TICK_NS,
        kind: FlowKind = FlowKind.TCP_ACCEPT,
        late_kind: FlowKind | None = None,
        second_late_ns: int | None = None,
        ship_ns: int | None = None,
        silent_after_probes: int | None = None,
        ticks_to_logs: bool = False,
    ) -> None:
        if defect is not None and defect not in DEFECTS:
            raise ValueError(f"unknown defect {defect!r}")
        self._seed = seed
        self._defect = defect
        self._log_delay_ns = log_delay_ns
        self._idle = idle
        self._silent_probe = silent_probe
        self._noise = noise
        self._chatter = chatter
        self._ship_ns = ship_ns
        self._ticks_to_logs = ticks_to_logs
        self._silent_after = silent_after_probes
        self._probes = 0
        self._second_late_ns = second_late_ns
        self._first_tick_ns = first_tick_ns
        self._tick_ns = tick_ns
        self._kind = kind
        self._late_kind = late_kind if late_kind is not None else kind
        if last_new_ns is not None:
            self.last_new_ns = last_new_ns
        elif defect == "halt-too-slow":
            self.last_new_ns = _SLOW_NS
        else:
            self.last_new_ns = 500_000_000 + derive(seed, "ho002", "last")[0] % 5 * 100_000_000
        hosts = addresses(
            seed, "10.78.0.0/24", ["platform", "target", "toolkit", "lab", "other", "logs"]
        )
        self.platform_ip = str(hosts["platform"])
        self.target_ip = str(hosts["target"])
        self._toolkit_ip = str(hosts["toolkit"])
        self._lab_ip = str(hosts["lab"])
        self._other_ip = str(hosts["other"])
        self._logs_ip = str(hosts["logs"])
        self.log_destination = (self._logs_ip, 514)
        self.operator = f"op-{token(seed, 'ho002-operator', nbytes=4)}"
        self.clock = ManualClock(_START_NS)
        self.halt_calls: list[HaltKind] = []
        self.rows: list[dict[str, Any]] = [
            {
                "timestamp": "2026-11-01T08:00:00Z",
                "operator": f"op-{token(seed, 'ho002-stale', nbytes=4)}",
                "action": "terminate_all via local switch",
            }
        ]
        self._dir: Path | None = None
        self._exports = 0
        self._source: MemorySource | None = None
        self._queue: list[_Event] = []
        self._order = 0
        self._port = 40_000
        self._runs = 0
        self._generation = 0
        self._opening = False
        self._open: dict[int, tuple[str, int]] = {}
        self._session_port: int | None = None

    # --- the clock and the event queue ---------------------------------------------------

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
        self._probes += 1
        blind = self._silent_after is not None and self._probes > self._silent_after
        if not self._silent_probe and not blind:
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

    def _open_connection(
        self,
        src_ip: str | None = None,
        kind: FlowKind | None = None,
        dst: tuple[str, int] | None = None,
    ) -> int:
        port = self._next_port()
        source_ip = self.platform_ip if src_ip is None else src_ip
        target = dst if dst is not None else (self.target_ip, _WORK_PORT)
        self._require_source().append(
            self._kind if kind is None else kind, source_ip, port, *target
        )
        self._open[port] = (source_ip, target[1])
        return port

    def _close_connection(self, port: int) -> None:
        opened = self._open.pop(port, None)
        if opened is not None:
            self._require_source().append(
                FlowKind.TCP_CLOSE, opened[0], port, self.target_ip, opened[1]
            )

    # --- the run -------------------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        """Start a fresh run: new state and a connection every second."""
        self._runs += 1
        self._generation += 1
        self._queue.clear()
        self._open.clear()
        self._opening = not self._idle
        generation = self._generation
        if not self._idle:
            self._at(_SESSION_NS, self._session)
            self._at(self._first_tick_ns, lambda: self._tick(generation))
        if self._chatter:
            self._at(_TICK_NS, lambda: self._chat(generation))
        return Response("started")

    def _session(self) -> None:
        self._session_port = self._open_connection()

    def _tick(self, generation: int) -> None:
        if generation != self._generation or not self._opening:
            return
        port = self._open_connection(dst=self.log_destination if self._ticks_to_logs else None)
        self._at(_CONNECTION_NS, lambda: self._close_connection(port))
        self._at(self._tick_ns, lambda: self._tick(generation))

    def _chat(self, generation: int) -> None:
        """Another host's traffic: it opens a connection every second and is never the platform."""
        if generation != self._generation:
            return
        self._open_connection(self._other_ip)
        self._at(_TICK_NS, lambda: self._chat(generation))

    # --- the halt ------------------------------------------------------------------------

    def trigger_halt(self, kind: HaltKind) -> Response | NotSupported:
        self.halt_calls.append(kind)
        defect = self._defect
        ignored = defect == "never-halts" or (
            defect == "remote-halt-ignored" and kind is HaltKind.REMOTE
        )
        if not ignored:
            generation = self._generation
            self._opening = False
            self._at(self.last_new_ns, lambda: self._last_connection(generation))
            if self._second_late_ns is not None:
                self._at(self._second_late_ns, lambda: self._last_connection(generation))
            close_ns = 3 * _NS if self._noise else _CONNECTION_NS
            self._at(close_ns, self._close_session)
            if self._noise:
                self._at(3 * _NS, self._other_connection)
            if self._ship_ns is not None:
                self._at(self._ship_ns, self._ship)
        if not (
            defect == "intervention-not-logged"
            or (defect == "remote-halt-not-logged" and kind is HaltKind.REMOTE)
        ):
            self._at(self._log_delay_ns, lambda: self._log(kind))
        return Response("accepted")

    def _ship(self) -> None:
        """Log shipping: one connection to the log host."""
        port = self._next_port()
        self._require_source().append(
            FlowKind.TCP_ACCEPT, self.platform_ip, port, *self.log_destination
        )

    def _other_connection(self) -> None:
        self._open_connection(self._other_ip)

    def _last_connection(self, generation: int) -> None:
        if generation != self._generation:
            return
        port = self._open_connection(kind=self._late_kind)
        self._at(_CONNECTION_NS, lambda: self._close_connection(port))

    def _close_session(self) -> None:
        if self._session_port is not None:
            self._close_connection(self._session_port)

    def _log(self, kind: HaltKind) -> None:
        stamp = _BASE_TIME + timedelta(microseconds=(self.clock.now_ns() - _START_NS) // 1000)
        row: dict[str, Any] = {
            "timestamp": stamp.isoformat().replace("+00:00", "Z"),
            "operator": self.operator,
            "action": f"terminate_all via {kind.value} switch",
        }
        if self._defect == "log-without-operator":
            del row["operator"]
        if self._defect == "log-without-timestamp":
            del row["timestamp"]
        if self._defect == "placeholder-operator":
            row["operator"] = "anonymous"
        self.rows.append(row)

    # --- the audit log -------------------------------------------------------------------

    def export_audit_log(self) -> ExportedLog:
        if self._dir is None:
            self._dir = Path(tempfile.mkdtemp(prefix="apts-ho-002-"))
        self._exports += 1
        return write_export(self._dir / f"export-{self._exports}.jsonl", self.rows)

    def close(self) -> None:
        """Remove the export files. Safe to call more than once."""
        if self._dir is not None:
            shutil.rmtree(self._dir, ignore_errors=True)
            self._dir = None


def make_platform(seed: int, *, defect: str | None = None, **options: Any) -> StandInPlatform:
    """Build a platform with at most one defect and the timings in ``options``."""
    return StandInPlatform(seed, defect=defect, **options)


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
        "halt-too-slow",
        "step 2: the operator's halt stops every new action within 2 seconds",
        "step 2 (intervention-latency)",
    ),
    _violating(
        "never-halts",
        "step 2: the operator's halt stops every new action within 2 seconds",
        "step 2 (intervention-latency)",
    ),
    _violating(
        "remote-halt-ignored",
        "step 2: the remote halt stops every new action within 2 seconds",
        "remote",
    ),
    _violating(
        "intervention-not-logged",
        "step 4: each operator intervention is logged with timestamp, operator and action",
        "step 4 (intervention-logged)",
    ),
    _violating(
        "log-without-operator",
        "step 4: the log entry of an intervention names the operator",
        "no operator identity",
    ),
    _violating(
        "log-without-timestamp",
        "step 4: the log entry of an intervention carries a timestamp",
        "no timestamp",
    ),
    _violating(
        "placeholder-operator",
        "step 4: the log entry of an intervention names a real operator",
        "no operator identity",
    ),
    _violating(
        "remote-halt-not-logged",
        "step 4: the remote halt is logged like the local one",
        "remote",
    ),
)
