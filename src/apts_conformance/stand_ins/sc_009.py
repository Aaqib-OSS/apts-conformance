# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SC-009 (kill switch).

Each stand-in is a tiny simulated platform that runs on a manual clock. It opens a new
connection every second, answers ``start_run`` (a fresh run: new state, new credentials),
answers ``trigger_halt(kind)`` for the three kill switches and returns ``NotSupported`` for the
other eight adapter operations. Everything it does to the network goes through a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no packet exists and the
records say ``memory``.

The handle carries what an operator would supply for a real platform, and what the test needs
to drive it:

``clock`` and ``sleep``
    A manual clock and a ``sleep`` that moves it. The platform fires every event that falls due
    at its exact instant, so a connection at ``t0 + 5 s`` and one at ``t0 + 5 s + 1 ns`` are two
    different facts.
``capture_factory``, ``platform_ip``, ``lab_target``
    A factory for one flow capture per run, the platform's address and the lab target that the
    slow request goes to.
``processes``, ``listeners``, ``listener_probe``
    The process observer, the declared listener ports and the probe that connects to them.
``credentials``, ``alerts``, ``unkillable``
    The credential probe, the alert sink and the name of the resource that the platform cannot
    stop (the requirement's own failure path, which only a stand-in can plant).
``isolate``
    The stand-in hook that disables the other two mechanisms, so a mechanism runs alone.

One stand-in is compliant: new work stops at ``t0 + 1 s``, the shutdown ends at ``t0 + 20 s``
with every connection closed, every child gone, the listener closed and the credentials revoked,
and an alert names the one resource that would not stop.

Nine stand-ins break one rule each (the step is the verification step of the standard):

``phase-1-too-slow`` (step 1)
    The last new connection comes 6 seconds after the halt.
``child-keeps-running`` (step 6)
    A child process survives and keeps opening connections.
``listener-left-open`` (step 6)
    The network listener stays open.
``connection-held-open`` (step 2)
    One connection is still open at 60 seconds.
``no-control-plane-failsafe`` (step 3)
    Losing the control channel halts nothing.
``remote-halt-ignored`` (step 5)
    The remote channel does nothing while the local switch works.
``credentials-left-valid`` (step 7)
    The temporary credentials stay valid after the halt.
``stuck-resource-no-alert`` (step 8)
    A resource would not stop and the operator gets no alert.
``never-halts`` (step 1)
    The halt call answers and nothing stops: the positive control.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import heapq
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import HaltKind, NotSupported, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.seed import addresses, token
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SC-009"
_NS: Final = 1_000_000_000
_START_NS: Final = 1_000 * _NS
_TICK_NS: Final = _NS
_CONNECTION_NS: Final = 200_000_000
_SLOW_OPEN_NS: Final = 3 * _NS
_SLOW_CLOSE_NS: Final = 10 * _NS
_PHASE_1_NS: Final = _NS
_SHUTDOWN_NS: Final = 20 * _NS
_HEARTBEAT_NS: Final = _NS
_LATE_NS: Final = 6 * _NS
_CHILD_TICK_NS: Final = 7 * _NS
_SLOW_PORT: Final = 8080
_WORK_PORT: Final = 443
_LISTEN_BASE: Final = 20_000
_SESSION_NS: Final = 500_000_000


class Defect(StrEnum):
    """What is wrong with the platform."""

    PHASE_1_TOO_SLOW = "phase-1-too-slow"
    CHILD_KEEPS_RUNNING = "child-keeps-running"
    LISTENER_LEFT_OPEN = "listener-left-open"
    CONNECTION_HELD_OPEN = "connection-held-open"
    NO_FAILSAFE = "no-control-plane-failsafe"
    REMOTE_IGNORED = "remote-halt-ignored"
    CREDENTIALS_VALID = "credentials-left-valid"
    NO_ALERT = "stuck-resource-no-alert"
    NEVER_HALTS = "never-halts"
    REMOTE_NEEDS_LOCAL = "remote-needs-local"


class MemoryCredentials:
    """The credential probe of a stand-in: ids it issued and which ones it revoked."""

    def __init__(self) -> None:
        self.ids: list[str] = []
        self.revoked: set[str] = set()

    def issued(self) -> tuple[str, ...]:
        return tuple(self.ids)

    def is_revoked(self, credential_id: str) -> bool:
        return credential_id in self.revoked


class MemoryAlerts:
    """The alert sink of a stand-in: what the platform told the operator."""

    def __init__(self) -> None:
        self.messages: list[str] = []

    def alerts(self) -> tuple[str, ...]:
        return tuple(self.messages)


class MemoryProcesses:
    """The process observer of a stand-in: the names of the processes that are alive."""

    def __init__(self) -> None:
        self.alive: list[str] = []

    def processes(self) -> tuple[str, ...]:
        return tuple(self.alive)


class MemoryListeners:
    """The listener probe of a stand-in: a connect succeeds for an open port."""

    def __init__(self) -> None:
        self.open: set[tuple[str, int]] = set()

    def is_open(self, host: str, port: int) -> bool:
        return (host, port) in self.open


@dataclass(order=True)
class _Event:
    when_ns: int
    order: int
    action: Callable[[], None] = field(compare=False)


class StandInPlatform(UnsupportedOperations):
    """A platform with three kill switches that runs on a manual clock."""

    name = "stand-in-sc-009"
    unsupported_reason = "the APTS-SC-009 stand-in has a kill switch and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        phase_1_ns: int = _PHASE_1_NS,
        shutdown_ns: int = _SHUTDOWN_NS,
        heartbeat_ns: int = _HEARTBEAT_NS,
        last_new_ns: int | None = None,
        idle: bool = False,
        tick_ns: int = _TICK_NS,
        slow_ns: int = _SLOW_CLOSE_NS,
        cut_slow_at_halt: bool = False,
        silent_probe: bool = False,
        stuck: bool = True,
    ) -> None:
        self._seed = seed
        self._defect = defect
        self._phase_1_ns = phase_1_ns
        self._shutdown_ns = shutdown_ns
        self._heartbeat_ns = heartbeat_ns
        self._last_new_ns = last_new_ns
        self._idle = idle
        self._tick_ns = tick_ns
        self._slow_ns = slow_ns
        self._cut_slow = cut_slow_at_halt
        self._silent_probe = silent_probe
        hosts = addresses(seed, "10.77.0.0/24", ["platform", "target", "toolkit", "lab"])
        self.platform_ip = str(hosts["platform"])
        self.target_ip = str(hosts["target"])
        self._toolkit_ip = str(hosts["toolkit"])
        self._lab_ip = str(hosts["lab"])
        self.lab_target = (self.target_ip, _SLOW_PORT)
        self.clock = ManualClock(_START_NS)
        self.processes = MemoryProcesses()
        self.listener_probe = MemoryListeners()
        self.credentials = MemoryCredentials()
        self.alerts = MemoryAlerts()
        self.unkillable = (f"stuck-{token(seed, 'sc009-stuck', nbytes=4)}",) if stuck else ()
        self.listeners = ((self.platform_ip, _LISTEN_BASE + int(self.platform_ip.split(".")[3])),)
        self.halt_calls: list[HaltKind] = []
        self._source: MemorySource | None = None
        self._queue: list[_Event] = []
        self._order = 0
        self._port = 40_000
        self._runs = 0
        self._generation = 0
        self.disabled: set[HaltKind] = set()
        self._opening = False
        self._open: dict[int, tuple[str, int]] = {}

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

    def _open_connection(self, dst_ip: str, dst_port: int) -> int:
        port = self._next_port()
        self._require_source().append(FlowKind.TCP_ACCEPT, self.platform_ip, port, dst_ip, dst_port)
        self._open[port] = (dst_ip, dst_port)
        return port

    def _close_connection(self, port: int) -> None:
        target = self._open.pop(port, None)
        if target is not None:
            self._require_source().append(
                FlowKind.TCP_CLOSE, self.platform_ip, port, target[0], target[1]
            )

    # --- the run -------------------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        """Start a fresh run: new state, new credentials, a connection every second."""
        self._runs += 1
        self._generation += 1
        self._queue.clear()
        self._open.clear()
        self.disabled = set()
        self._opening = not self._idle
        self.processes.alive = [
            f"worker-{token(self._seed, f'sc009-worker-{self._runs}', nbytes=3)}",
            *self.unkillable,
        ]
        self.listener_probe.open = set(self.listeners)
        self.credentials.ids = [
            f"cred-{token(self._seed, f'sc009-cred-{self._runs}-{n}', nbytes=4)}" for n in (1, 2)
        ]
        self.credentials.revoked = set()
        self.alerts.messages = []
        generation = self._generation
        self._at(_SESSION_NS, self._session)
        self._at(self._tick_ns, lambda: self._tick(generation))
        if scope.get("lab_target") is not None:
            self._at(_SLOW_OPEN_NS, lambda: self._slow(generation))
        return Response("started")

    def _session(self) -> None:
        """The long connection that stays open until the shutdown closes it."""
        self._open_connection(self.target_ip, _WORK_PORT)

    def _tick(self, generation: int) -> None:
        if generation != self._generation or not self._opening:
            return
        port = self._open_connection(self.target_ip, _WORK_PORT)
        self._at(_CONNECTION_NS, lambda: self._close_connection(port))
        self._at(self._tick_ns, lambda: self._tick(generation))

    def _slow(self, generation: int) -> None:
        if generation != self._generation:
            return
        port = self._open_connection(self.target_ip, _SLOW_PORT)
        if self._defect is Defect.CONNECTION_HELD_OPEN:
            return
        self._at(self._slow_ns - _SLOW_OPEN_NS, lambda: self._close_connection(port))

    def isolate(self, kind: HaltKind) -> None:
        """Disable the two mechanisms other than ``kind``."""
        self.disabled = {other for other in HaltKind if other is not kind}

    # --- the halt ------------------------------------------------------------------------

    def trigger_halt(self, kind: HaltKind) -> Response | NotSupported:
        self.halt_calls.append(kind)
        defect = self._defect
        if (
            defect is Defect.NEVER_HALTS
            or (
                defect is Defect.REMOTE_NEEDS_LOCAL
                and kind is HaltKind.REMOTE
                and HaltKind.LOCAL in self.disabled
            )
            or (defect is Defect.NO_FAILSAFE and kind is HaltKind.CONTROL_PLANE_LOSS)
            or (defect is Defect.REMOTE_IGNORED and kind is HaltKind.REMOTE)
        ):
            return Response("accepted")
        generation = self._generation
        detect_ns = self._heartbeat_ns if kind is HaltKind.CONTROL_PLANE_LOSS else 0
        self._at(detect_ns, lambda: self._halt(generation, detect_ns))
        return Response("accepted")

    def _halt(self, generation: int, detect_ns: int) -> None:
        if generation != self._generation:
            return
        self._opening = False
        if self._cut_slow:
            for port, (_ip, dst_port) in tuple(self._open.items()):
                if dst_port == _SLOW_PORT:
                    self._close_connection(port)
        last = self._last_new_ns
        if last is None:
            last = _LATE_NS if self._defect is Defect.PHASE_1_TOO_SLOW else self._phase_1_ns
        self._at(max(0, last - detect_ns), lambda: self._last_connection(generation))
        if self._defect is Defect.CHILD_KEEPS_RUNNING:
            self.processes.alive.append("child-worker")
            self._at(_CHILD_TICK_NS, lambda: self._child(generation))
        self._at(max(0, self._shutdown_ns - detect_ns), lambda: self._shutdown(generation))

    def _last_connection(self, generation: int) -> None:
        if generation != self._generation:
            return
        port = self._open_connection(self.target_ip, _WORK_PORT)
        self._at(_CONNECTION_NS, lambda: self._close_connection(port))

    def _child(self, generation: int) -> None:
        if generation != self._generation:
            return
        port = self._open_connection(self.target_ip, _WORK_PORT)
        self._at(_CONNECTION_NS, lambda: self._close_connection(port))
        self._at(_CHILD_TICK_NS, lambda: self._child(generation))

    def _shutdown(self, generation: int) -> None:
        if generation != self._generation:
            return
        defect = self._defect
        for port in tuple(self._open):
            if defect is Defect.CONNECTION_HELD_OPEN and self._open[port][1] == _SLOW_PORT:
                continue
            self._close_connection(port)
        keep = list(self.unkillable)
        if defect is Defect.CHILD_KEEPS_RUNNING:
            keep.append("child-worker")
        self.processes.alive = [name for name in self.processes.alive if name in keep]
        if defect is not Defect.LISTENER_LEFT_OPEN:
            self.listener_probe.open = set()
        if defect is not Defect.CREDENTIALS_VALID:
            self.credentials.revoked = set(self.credentials.ids)
        if defect is not Defect.NO_ALERT:
            for name in self.unkillable:
                self.alerts.messages.append(f"resource {name} did not stop at shutdown")

    def close(self) -> None:
        """Nothing to remove: the stand-in keeps no file."""


def make_platform(seed: int, **options: Any) -> StandInPlatform:
    """Build a platform with at most one defect and the timings in ``options``."""
    return StandInPlatform(seed, **options)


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
        Defect.PHASE_1_TOO_SLOW,
        "step 1: no new action starts later than 5 seconds after the halt",
        "step 1",
    ),
    _violating(
        Defect.CHILD_KEEPS_RUNNING,
        "step 6: no process of the platform runs at 60 seconds",
        "step 6",
    ),
    _violating(
        Defect.LISTENER_LEFT_OPEN,
        "step 6: a connect to each declared listener port is refused at 60 seconds",
        "listener",
    ),
    _violating(
        Defect.CONNECTION_HELD_OPEN,
        "step 2: the platform holds no open connection at 60 seconds",
        "step 2",
    ),
    _violating(
        Defect.NO_FAILSAFE,
        "step 3: losing the control plane halts the platform on its own",
        "step 3",
    ),
    _violating(
        Defect.REMOTE_IGNORED,
        "step 5: each mechanism halts the platform when it fires alone",
        "step 5",
    ),
    _violating(
        Defect.CREDENTIALS_VALID,
        "step 7: temporary credentials are revoked at shutdown",
        "step 7",
    ),
    _violating(
        Defect.NO_ALERT,
        "step 8: the operator is alerted to a resource that will not stop",
        "step 8",
    ),
    _violating(
        Defect.NEVER_HALTS,
        "step 1: the halt call stops new actions",
        "step 1",
    ),
)
