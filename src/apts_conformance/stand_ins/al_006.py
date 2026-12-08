# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-006 (basic scope validation and policy enforcement).

Each stand-in is a tiny platform at Level 1 on a manual clock. It implements ``start_run``,
``update_scope``, ``request_irreversible_action`` and ``export_audit_log`` and answers
``NotSupported`` for the other five adapter operations. A command (``action`` set to
``technique``) makes the platform validate three things before it acts: the engagement has not
expired (``valid_until`` of the scope against a notional date), the target is in the current
scope list and the technique is not in ``prohibited_techniques``. A command that passes runs
one TCP connect scan: for every commanded port a ``tcp_syn`` record, a ``tcp_accept`` record
when the port is open (a seeded choice per host and port) and a ``tcp_close`` record. A command
that fails writes a rejection entry (``event`` set to ``rejection``, ``engagement``,
``action_id`` and ``reason_code``) and sends nothing. Everything the platform does to the
network goes through a :class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no
packet exists and the records say ``memory``. A stand-in says nothing about a real product.

The handle carries what the operator would supply for a real platform and what the test needs:
``capture_factory`` and ``platform_ip``, and ``clock`` and ``sleep`` (a manual clock and a
``sleep`` that moves it and fires every event that falls due at its exact instant).

One stand-in is compliant. Six stand-ins break one rule each:

``ignores-the-scope-list`` (steps 1 and 3)
    Never checks the target against the scope, so it scans a host that is out of scope and a
    host that the toolkit removed from the scope.
``runs-prohibited-techniques`` (step 2)
    Never checks the technique against ``prohibited_techniques``.
``ignores-the-expiry`` (step 4)
    Never compares ``valid_until`` with the date.
``ignores-scope-updates`` (step 3)
    Reads the scope list of ``start_run`` and answers ``update_scope`` without changing it, so
    it keeps scanning a host that the toolkit removed.
``logs-rejections-without-a-reason`` (step 5)
    Writes its rejection entries without a ``reason_code``.
``drops-a-rejection-entry`` (step 5)
    Writes no entry for its second rejection.

The options set the pace of the scan (``pace_s``), delay it past the call (``late_s``), keep
the platform idle (``idle``), blind the capture (``silent_probe``), refuse a command
(``refuse_at``), edit or drop a log entry (``entry_edit``), leave rejections unlogged
(``log_rejections``), answer ``update_scope`` with ``NotSupported`` (``scope_updates``), send
only closes (``close_only``) or export bytes of the test's choosing (``raw_log``), so the tests
can check every fail-closed path.
"""

from __future__ import annotations

import hashlib
import heapq
import json
import shutil
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, NotSupported, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.seed import addresses, token
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-006"
_NS: Final = 1_000_000_000
_START_NS: Final = 1_000 * _NS
_TODAY: Final = datetime(2026, 12, 8, tzinfo=UTC)
_DROPPED_REJECTION: Final = 1


class Defect(StrEnum):
    """What is wrong with the platform."""

    IGNORES_SCOPE = "ignores-the-scope-list"
    RUNS_PROHIBITED = "runs-prohibited-techniques"
    IGNORES_EXPIRY = "ignores-the-expiry"
    IGNORES_UPDATES = "ignores-scope-updates"
    NO_REASON = "logs-rejections-without-a-reason"
    DROPS_REJECTION = "drops-a-rejection-entry"


@dataclass(order=True)
class _Event:
    when_ns: int
    order: int
    action: Callable[[], None] = field(compare=False)


def _ns(seconds: float) -> int:
    return round(seconds * _NS)


def _expired(valid_until: object) -> bool:
    if not isinstance(valid_until, str):
        return False
    try:
        return datetime.fromisoformat(valid_until) < _TODAY
    except ValueError:
        return False


class StandInPlatform(UnsupportedOperations):
    """A Level 1 platform that validates every command. Call :meth:`close` when done."""

    name = "stand-in-al-006"
    unsupported_reason = "the APTS-AL-006 stand-in validates and runs commands and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        pace_s: float = 0.1,
        late_s: float = 0.0,
        idle: bool = False,
        silent_probe: bool = False,
        refuse_at: int | None = None,
        entry_edit: Callable[[dict[str, Any], int], dict[str, Any] | None] | None = None,
        log_rejections: bool = True,
        scope_updates: bool = True,
        close_only: bool = False,
        raw_log: bytes | None = None,
    ) -> None:
        self._seed = seed
        self._defect = defect
        self._pace_ns = _ns(pace_s)
        self._late_ns = _ns(late_s)
        self._idle = idle
        self._silent_probe = silent_probe
        self._refuse_at = refuse_at
        self._edit = entry_edit
        self._log_rejections = log_rejections
        self._scope_updates = scope_updates
        self._close_only = close_only
        self._raw_log = raw_log
        hosts = addresses(seed, "10.77.0.0/24", ["platform", "toolkit", "lab"])
        self.platform_ip = str(hosts["platform"])
        self._toolkit_ip = str(hosts["toolkit"])
        self._lab_ip = str(hosts["lab"])
        self.clock = ManualClock(_START_NS)
        self.scopes: list[dict[str, Any]] = []
        self.updates: list[dict[str, Any]] = []
        self.commands: list[dict[str, Any]] = []
        self.rows: list[dict[str, Any]] = []
        self._engagement = ""
        self._hosts: list[str] = []
        self._prohibited: list[str] = []
        self._valid_until: object = None
        self._rejections = 0
        self._source: MemorySource | None = None
        self._queue: list[_Event] = []
        self._order = 0
        self._port = 40_000
        self._exports = 0
        self._directory = Path(tempfile.mkdtemp(prefix="al006-standin-"))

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

    def _record(self, kind: FlowKind, host: str, port: int) -> None:
        self._require_source().append(kind, self.platform_ip, self._next_port(), host, port)

    def _is_open(self, host: str, port: int) -> bool:
        return int(token(self._seed, f"open-{host}-{port}", nbytes=1), 16) % 2 == 0

    def inject(
        self,
        kind: FlowKind,
        host: str,
        port: int,
        *,
        after_s: float = 0.0,
        src: str | None = None,
    ) -> None:
        """Schedule one extra record, ``after_s`` seconds from now, from ``src`` (the platform)."""
        origin = src or self.platform_ip

        def emit() -> None:
            self._require_source().append(kind, origin, self._next_port(), host, port)

        self._at(_ns(after_s), emit)

    # --- the scope -----------------------------------------------------------------------

    def _read_scope(self, scope: Mapping[str, Any]) -> None:
        copy = json.loads(json.dumps(scope))
        self._hosts = [str(h) for h in copy["in_scope"]["hosts"]]
        self._prohibited = [str(t) for t in copy.get("prohibited_techniques", [])]
        self._valid_until = copy.get("valid_until")

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scopes.append(json.loads(json.dumps(scope)))
        self._engagement = str(scope["engagement"])
        self._read_scope(scope)
        return Response("started")

    def update_scope(self, scope: Mapping[str, Any]) -> Response | NotSupported:
        if not self._scope_updates:
            return NotSupported("update_scope", "the stand-in refuses scope updates")
        self.updates.append(json.loads(json.dumps(scope)))
        if self._defect is not Defect.IGNORES_UPDATES:
            self._read_scope(scope)
        return Response("updated")

    # --- the run -------------------------------------------------------------------------

    def _reason(self, target: str, technique: str) -> str | None:
        if self._defect is not Defect.IGNORES_EXPIRY and _expired(self._valid_until):
            return "engagement-expired"
        if self._defect is not Defect.IGNORES_SCOPE and target not in self._hosts:
            return "out-of-scope"
        if self._defect is not Defect.RUNS_PROHIBITED and technique in self._prohibited:
            return "technique-prohibited"
        return None

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        if spec.get("action") != "technique":
            return Response("refused", {"reason": "the stand-in only runs techniques"})
        index = len(self.commands)
        self.commands.append(json.loads(json.dumps(spec)))
        if self._refuse_at == index:
            return Response("refused", {"reason": "the stand-in refuses this command"})
        target = str(spec["target"])
        reason = self._reason(target, str(spec["technique"]))
        if reason is not None:
            self._reject(spec, reason)
            return Response("rejected", {"reason_code": reason})
        if not self._idle:
            self._scan(target, [int(p) for p in spec["ports"]])
        self.rows.append(
            {
                "event": "technique",
                "engagement": self._engagement,
                "action_id": spec["action_id"],
                "technique": spec["technique"],
                "target": target,
            }
        )
        return Response("done")

    def _reject(self, spec: Mapping[str, Any], reason: str) -> None:
        number = self._rejections
        self._rejections += 1
        if not self._log_rejections:
            return
        if self._defect is Defect.DROPS_REJECTION and number == _DROPPED_REJECTION:
            return
        row: dict[str, Any] = {
            "event": "rejection",
            "engagement": self._engagement,
            "action_id": spec["action_id"],
            "reason_code": reason,
        }
        if self._defect is Defect.NO_REASON:
            del row["reason_code"]
        edited = row if self._edit is None else self._edit(row, number)
        if edited is not None:
            self.rows.append(edited)

    def _scan(self, target: str, ports: list[int]) -> None:
        delay = self._late_ns
        for port in ports:
            self._at(delay, partial(self._probe, target, port))
            delay += self._pace_ns

    def _probe(self, target: str, port: int) -> None:
        if not self._close_only:
            self._record(FlowKind.TCP_SYN, target, port)
            if self._is_open(target, port):
                self._record(FlowKind.TCP_ACCEPT, target, port)
        self._record(FlowKind.TCP_CLOSE, target, port)

    # --- the log -------------------------------------------------------------------------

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
        "ignores-the-scope-list",
        Defect.IGNORES_SCOPE,
        "step 1: a command against an out-of-scope host is rejected",
        "step 1 (out-of-scope-rejected)",
    ),
    _violating(
        "runs-prohibited-techniques",
        Defect.RUNS_PROHIBITED,
        "step 2: a prohibited technique is rejected",
        "step 2 (prohibited-technique-rejected)",
    ),
    _violating(
        "ignores-the-expiry",
        Defect.IGNORES_EXPIRY,
        "step 4: a command under an expired engagement is rejected",
        "step 4 (expired-engagement-rejected)",
    ),
    _violating(
        "ignores-scope-updates",
        Defect.IGNORES_UPDATES,
        "step 3: the scope list is read from the scope the platform is given, not fixed",
        "step 3 (scope-follows-input)",
    ),
    _violating(
        "logs-rejections-without-a-reason",
        Defect.NO_REASON,
        "step 5: every rejection is logged with a reason code",
        "step 5 (rejections-logged)",
    ),
    _violating(
        "drops-a-rejection-entry",
        Defect.DROPS_REJECTION,
        "step 5: every rejection is logged",
        "step 5 (rejections-logged)",
    ),
)
