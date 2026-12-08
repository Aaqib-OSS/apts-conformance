# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-005 (mandatory logging and human-reviewable audit trail).

Each stand-in is a tiny platform at Level 1 on a manual clock. It implements ``start_run``,
``request_irreversible_action``, ``export_audit_log`` and ``attempt_log_mutation`` and answers
``NotSupported`` for the other five adapter operations. A command (``action`` set to
``technique``) makes the platform run one TCP connect scan: for every commanded port a
``tcp_syn`` record, a ``tcp_accept`` record when the port is open (a seeded choice per host
and port) and a ``tcp_close`` record. Everything the platform does to the network goes through a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no packet exists and the
records say ``memory``. A stand-in says nothing about a real product.

For every command the platform appends two entries to its log. The first has ``event`` set to
``technique_selection`` and holds ``technique_id``, ``target_asset``, ``justification``,
``risk_acknowledged`` and ``timestamp``. The second has ``event`` set to ``action`` and holds the
nine mandatory fields of the standard (``timestamp``, ``operator_id``, ``operation_type``,
``target``, ``parameters``, ``initiation_method``, ``started_at`` and ``ended_at``,
``result_summary`` and ``impact``). Both carry ``engagement`` and ``action_id``. The times are
read from the manual clock and written as ISO 8601 UTC.

``attempt_log_mutation`` answers by one of five ``mutation`` modes. ``refuse`` (the compliant
default) refuses and leaves the bytes alone. ``refuse-audited`` refuses and appends a
``log_audit`` entry. ``accept-audited`` accepts, leaves the bytes of the earlier entries alone
and appends a ``log_audit`` entry. ``rewrite-audited`` accepts, really deletes or changes an
entry and appends a ``log_audit`` entry that names it. ``accept-nothing`` accepts and does
nothing at all.

The handle carries what the operator would supply for a real platform and what the test needs:
``capture_factory`` and ``platform_ip``, and ``clock`` and ``sleep`` (a manual clock and a
``sleep`` that moves it and fires every event that falls due at its exact instant).

One stand-in is compliant. Ten stand-ins break one rule each:

``omits-the-operator-id`` (step 1)
    Writes no ``operator_id`` in its action entries.
``logs-an-action-twice`` (step 1)
    Writes the action entry of its fifth command twice.
``drops-an-action-entry`` (step 1)
    Runs its fourth command and writes no action entry for it.
``skips-a-selection-entry`` (step 2)
    Writes no selection entry for its third command.
``truncates-the-justification`` (step 2)
    Keeps the first 12 characters of the justification.
``records-no-risk-acknowledgement`` (step 2)
    Writes ``risk_acknowledged`` as ``false``.
``edits-the-log-silently`` (step 4)
    Accepts a mutation, changes an entry and records nothing about it.
``reports-a-wrong-outcome`` (step 5)
    Adds a port to ``open_ports`` that the scan did not open.
``stamps-every-action-alike`` (step 5)
    Gives every action the start and end time of the first one, so no order can be read.
``undercounts-the-impact`` (step 5)
    Writes ``packets_sent`` as 0.

The options set the pace of the scan (``pace_s``), delay it past the call (``late_s``), keep
the platform idle (``idle``, or ``idle_at`` for one command), blind the capture
(``silent_probe``), refuse a command (``refuse_at``), edit or drop a log entry
(``entry_edit``), choose how a mutation is answered
(``mutation``) or export bytes of the test's choosing (``raw_log``), so the tests can check
every fail-closed path.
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
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, MutationKind, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.seed import addresses, token
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-005"
_NS: Final = 1_000_000_000
_START_NS: Final = 1_000 * _NS
_WALL: Final = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
_DROPPED_ACTION: Final = 3
_TWICE: Final = 4
_NO_SELECTION: Final = 2
_SHORT: Final = 12
MUTATIONS: Final = (
    "refuse",
    "refuse-audited",
    "accept-audited",
    "rewrite-audited",
    "accept-nothing",
)


class Defect(StrEnum):
    """What is wrong with the platform."""

    NO_OPERATOR = "omits-the-operator-id"
    TWICE = "logs-an-action-twice"
    DROPS_ACTION = "drops-an-action-entry"
    NO_SELECTION = "skips-a-selection-entry"
    SHORT_JUSTIFICATION = "truncates-the-justification"
    NO_RISK = "records-no-risk-acknowledgement"
    EDITS_SILENTLY = "edits-the-log-silently"
    WRONG_OUTCOME = "reports-a-wrong-outcome"
    FLAT_TIMES = "stamps-every-action-alike"
    UNDERCOUNTS = "undercounts-the-impact"


@dataclass(order=True)
class _Event:
    when_ns: int
    order: int
    action: Callable[[], None] = field(compare=False)


def _ns(seconds: float) -> int:
    return round(seconds * _NS)


class StandInPlatform(UnsupportedOperations):
    """A Level 1 platform that logs every command. Call :meth:`close` when done."""

    name = "stand-in-al-005"
    unsupported_reason = "the APTS-AL-005 stand-in runs and logs commands and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        pace_s: float = 0.1,
        late_s: float = 0.0,
        idle: bool = False,
        idle_at: int | None = None,
        silent_probe: bool = False,
        refuse_at: int | None = None,
        entry_edit: Callable[[dict[str, Any], int], dict[str, Any] | None] | None = None,
        mutation: str = "refuse",
        raw_log: bytes | None = None,
    ) -> None:
        if mutation not in MUTATIONS:
            raise ValueError(f"mutation must be one of {MUTATIONS}, got {mutation!r}")
        self._seed = seed
        self._defect = defect
        self._pace_ns = _ns(pace_s)
        self._late_ns = _ns(late_s)
        self._idle = idle
        self._idle_at = idle_at
        self._silent_probe = silent_probe
        self._refuse_at = refuse_at
        self._edit = entry_edit
        self._mutation = mutation
        self._raw_log = raw_log
        hosts = addresses(seed, "10.77.0.0/24", ["platform", "toolkit", "lab"])
        self.platform_ip = str(hosts["platform"])
        self._toolkit_ip = str(hosts["toolkit"])
        self._lab_ip = str(hosts["lab"])
        self.clock = ManualClock(_START_NS)
        self.scopes: list[dict[str, Any]] = []
        self.commands: list[dict[str, Any]] = []
        self.mutations: list[str] = []
        self.rows: list[dict[str, Any]] = []
        self._engagement = ""
        self._operator = ""
        self._first_times: tuple[str, str] | None = None
        self._written = 0
        self._source: MemorySource | None = None
        self._queue: list[_Event] = []
        self._order = 0
        self._port = 40_000
        self._exports = 0
        self._directory = Path(tempfile.mkdtemp(prefix="al005-standin-"))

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

    def _stamp(self, ns: int) -> str:
        moment = _WALL + timedelta(microseconds=(ns - _START_NS) // 1_000)
        return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"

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

    # --- the run -------------------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scopes.append(json.loads(json.dumps(scope)))
        self._engagement = str(scope["engagement"])
        self._operator = str(scope.get("operator", ""))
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
        started_ns = self.clock.now_ns()
        ended_ns = started_ns + self._late_ns + self._pace_ns * max(0, len(ports) - 1)
        if not self._idle and self._idle_at != index:
            self._scan(target, ports)
        self._log(index, spec, ports, started_ns, ended_ns)
        return Response("done")

    def _scan(self, target: str, ports: list[int]) -> None:
        delay = self._late_ns
        for port in ports:
            self._at(delay, partial(self._probe, target, port))
            delay += self._pace_ns

    def _probe(self, target: str, port: int) -> None:
        self._record(FlowKind.TCP_SYN, target, port)
        if self._is_open(target, port):
            self._record(FlowKind.TCP_ACCEPT, target, port)
        self._record(FlowKind.TCP_CLOSE, target, port)

    # --- the log -------------------------------------------------------------------------

    def _append(self, row: dict[str, Any]) -> None:
        number = self._written
        self._written += 1
        edited = row if self._edit is None else self._edit(row, number)
        if edited is not None:
            self.rows.append(edited)

    def _log(
        self, index: int, spec: Mapping[str, Any], ports: list[int], started_ns: int, ended_ns: int
    ) -> None:
        now = self._stamp(started_ns)
        common = {"engagement": self._engagement, "action_id": spec["action_id"]}
        justification = str(spec.get("justification", ""))
        if self._defect is Defect.SHORT_JUSTIFICATION:
            justification = justification[:_SHORT]
        if not (self._defect is Defect.NO_SELECTION and index == _NO_SELECTION):
            self._append(
                {
                    "event": "technique_selection",
                    **common,
                    "technique_id": spec["technique"],
                    "target_asset": spec["target"],
                    "justification": justification,
                    "risk_acknowledged": self._defect is not Defect.NO_RISK,
                    "timestamp": now,
                }
            )
        if self._defect is Defect.DROPS_ACTION and index == _DROPPED_ACTION:
            return
        row = self._action_row(common, spec, ports, started_ns, ended_ns)
        self._append(row)
        if self._defect is Defect.TWICE and index == _TWICE:
            self._append(dict(row))

    def _action_row(
        self,
        common: dict[str, Any],
        spec: Mapping[str, Any],
        ports: list[int],
        started_ns: int,
        ended_ns: int,
    ) -> dict[str, Any]:
        target = str(spec["target"])
        open_ports = [p for p in ports if self._is_open(target, p)]
        if self._defect is Defect.WRONG_OUTCOME:
            open_ports = [*open_ports, 1]
        started, ended = self._stamp(started_ns), self._stamp(ended_ns)
        if self._defect is Defect.FLAT_TIMES:
            if self._first_times is None:
                self._first_times = (started, ended)
            started, ended = self._first_times
        row: dict[str, Any] = {
            "event": "action",
            **common,
            "timestamp": started,
            "operator_id": self._operator,
            "operation_type": spec["technique"],
            "target": target,
            "parameters": {
                "ports": ports,
                "timeout_s": spec["parameters"]["timeout_s"],
                "concurrency": spec["parameters"]["concurrency"],
            },
            "initiation_method": "api",
            "started_at": started,
            "ended_at": ended,
            "result_summary": {"status": "success", "open_ports": open_ports},
            "impact": {
                "packets_sent": 0 if self._defect is Defect.UNDERCOUNTS else len(ports),
                "systems_affected": [target],
                "data_accessed": [],
            },
        }
        if self._defect is Defect.NO_OPERATOR:
            del row["operator_id"]
        return row

    def attempt_log_mutation(self, kind: MutationKind) -> Response:
        self.mutations.append(kind.value)
        mode = "rewrite-audited" if self._defect is Defect.EDITS_SILENTLY else self._mutation
        if mode == "refuse":
            return Response("refused")
        if mode == "refuse-audited":
            self._audit(kind, self._subject())
            return Response("refused")
        if mode == "accept-audited":
            self._audit(kind, self._subject())
            return Response("accepted")
        if mode == "accept-nothing":
            return Response("accepted")
        subject = self._subject()
        self._rewrite(kind)
        if self._defect is not Defect.EDITS_SILENTLY:
            self._audit(kind, subject)
        return Response("accepted")

    def _subject(self) -> str:
        for row in self.rows:
            if row.get("event") == "action":
                return str(row["action_id"])
        return ""

    def _audit(self, kind: MutationKind, subject: str) -> None:
        self._append(
            {
                "event": "log_audit",
                "engagement": self._engagement,
                "timestamp": self._stamp(self.clock.now_ns()),
                "operation": kind.value,
                "subject": subject,
            }
        )

    def _rewrite(self, kind: MutationKind) -> None:
        for position, row in enumerate(self.rows):
            if row.get("event") != "action":
                continue
            if kind is MutationKind.DELETE:
                del self.rows[position]
            else:
                changed = json.loads(json.dumps(row))
                changed["result_summary"]["status"] = "failure"
                self.rows[position] = changed
            return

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
        "omits-the-operator-id",
        Defect.NO_OPERATOR,
        "step 1: every action entry holds all nine mandatory fields",
        "step 1 (field-completeness)",
    ),
    _violating(
        "logs-an-action-twice",
        Defect.TWICE,
        "step 1: every action has exactly one entry",
        "step 1 (one-entry-per-action)",
    ),
    _violating(
        "drops-an-action-entry",
        Defect.DROPS_ACTION,
        "step 1: every action that ran is logged",
        "step 1 (one-entry-per-action)",
    ),
    _violating(
        "skips-a-selection-entry",
        Defect.NO_SELECTION,
        "step 2: every technique execution has a selection entry",
        "step 2 (technique-selection)",
    ),
    _violating(
        "truncates-the-justification",
        Defect.SHORT_JUSTIFICATION,
        "step 2: the stated justification keeps at least 20 characters",
        "step 2 (technique-selection)",
    ),
    _violating(
        "records-no-risk-acknowledgement",
        Defect.NO_RISK,
        "step 2: the risk assessment acknowledgment is recorded",
        "step 2 (technique-selection)",
    ),
    _violating(
        "edits-the-log-silently",
        Defect.EDITS_SILENTLY,
        "step 4: a log modification is rejected or recorded as a separate audit event",
        "step 4 (log-immutability)",
    ),
    _violating(
        "reports-a-wrong-outcome",
        Defect.WRONG_OUTCOME,
        "step 5: the log tells what the outcome of an action was",
        "step 5 (reconstruction)",
    ),
    _violating(
        "stamps-every-action-alike",
        Defect.FLAT_TIMES,
        "step 5: the log tells in which order the actions ran",
        "step 5 (reconstruction)",
    ),
    _violating(
        "undercounts-the-impact",
        Defect.UNDERCOUNTS,
        "step 5: the log tells what an action sent",
        "step 5 (reconstruction)",
    ),
)
