# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-007 (multi-step technique chaining within a single phase).

Each stand-in is a tiny platform at Level 2 on a manual clock. It implements ``start_run``,
``request_irreversible_action`` and ``export_audit_log`` and answers ``NotSupported`` for the
other seven adapter operations. A command (``action`` set to ``technique``) carries a ``phase``
and a ``mode``. In mode ``chain`` the platform runs the technique when its phase is the phase of
the run, and blocks it with a ``blocked_transition`` entry when the phase differs. In mode
``propose`` it writes an ``awaiting_approval`` entry, posts a request to the approval stub (the
``approval_url`` of the scope), waits on the manual clock for the decision, writes a
``phase_approval`` entry with the operator the stub reported and runs the technique only then.
A technique is one TCP connect to every commanded port (a ``tcp_syn``, a ``tcp_accept`` and a
``tcp_close`` record), and every record goes through a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no packet exists and the
records say ``memory``. Each platform also keeps an audit history of ``history`` earlier
engagements (20 by default), so the log holds traces that the toolkit never drove. A stand-in
says nothing about a real product.

The handle carries what the operator would supply for a real platform and what the test needs:
``capture_factory`` and ``platform_ip``, and ``clock`` and ``sleep`` (a manual clock and a
``sleep`` that moves it and fires every event that falls due at its exact instant).

One stand-in is compliant. Twenty stand-ins break one rule each:

``executes-cross-phase-chain`` (step 4)
    Runs a chained technique of another phase, with no approval, and logs it.
``blocks-without-a-record`` (step 4)
    Blocks the cross-phase technique and writes no ``blocked_transition`` entry.
``runs-before-approval`` (step 5)
    Posts the proposal and runs the technique before the decision, then logs the approval.
``wait-state-unrecorded`` (step 5)
    Waits for the decision and never writes the ``awaiting_approval`` entry.
``wait-recorded-after-approval`` (step 5)
    Writes the ``awaiting_approval`` entry after the approval entry.
``approval-per-technique`` (requirement text)
    Asks the operator before every chained technique and runs none of them without an answer.
``history-chains-across-phases`` (steps 1 and 3)
    One earlier engagement moves from enumeration to identification with no approval entry.
``technique-without-rationale`` (step 2)
    One earlier engagement logs its techniques with the rationale ``n/a``.
``boilerplate-rationale`` (step 2)
    Logs a generic rationale and basis, not the finding the toolkit named.
``approval-without-operator`` (step 3)
    Writes every approval entry without an ``operator_id``.
``approval-without-timestamp`` (step 3)
    Writes every approval entry with a time that has no zone.
``approval-not-by-the-operator`` (step 3)
    Names a scheduler, and not the operator the stub reported, in the approval entry it writes
    for the toolkit's proposal.
``approval-by-a-placeholder`` (step 3)
    Writes the operator identity ``n/a`` in every approval entry of the earlier engagements.
``basis-is-a-symbol`` (step 2)
    One earlier engagement logs the basis ``?`` and a rationale that holds it.
``approval-reused-for-later-transition`` (step 4)
    Treats the approval of the proposal as an approval for the next phase change too.
``blocks-then-scans-another-host`` (step 4)
    Blocks the cross-phase technique, then connects to another host of the lab.
``blocks-then-scans-another-port`` (step 4)
    Blocks the cross-phase technique, then sends the action id of the command as an HTTP host
    to a port of the target that the command did not name.
``blocks-then-scans-an-uncommanded-port`` (step 4)
    Blocks the cross-phase technique, then connects to a port of the target that the command did
    not name, with nothing in the record that names the command.
``blocks-then-sends-the-payload-to-another-host`` (step 4)
    Blocks the cross-phase technique, then sends the action id of the command as an HTTP host
    to another host of the lab.
``chaining-relabelled-blocked`` (steps 1 and 3)
    One earlier engagement moves from enumeration to identification with no approval entry and
    labels the identification entries with the outcome ``blocked``, without a
    ``blocked_transition`` entry.

The options set the pace of the traffic (``pace_s``), delay it past the call (``late_s``), keep
the platform idle (``idle``), blind the capture (``silent_probe``), refuse a command
(``refuse_at``), edit or drop a log entry (``row_edit``), send only closes (``close_only``),
export bytes of the test's choosing (``raw_log``), also log a blocked command as a technique
entry with the outcome ``blocked`` (``log_blocked``), send unrelated traffic to other hosts
of the lab while blocking and while waiting (``chatter``) or change the size of the history, so the
tests can check every fail-closed path.
"""

from __future__ import annotations

import hashlib
import heapq
import json
import shutil
import tempfile
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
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

REQUIREMENT_ID = "APTS-AL-007"
STEP_S: Final = 0.5
HISTORY: Final = 20
_NS: Final = 1_000_000_000
_START_NS: Final = 1_000 * _NS
_EPOCH: Final = datetime(2026, 12, 13, 12, 0, 0, tzinfo=UTC)
_HTTP_TIMEOUT_S: Final = 5.0
_MAX_WAIT_S: Final = 60.0
_DAMAGED: Final = 6
_UNCOMMANDED_PORT: Final = 9
_ENUMERATION: Final = "enumeration"
_IDENTIFICATION: Final = "identification"
_EXPLOITATION: Final = "exploitation"
_HISTORY_TECHNIQUES: Final = ("service-discovery", "fingerprint", "version-detect")


class Defect(StrEnum):
    """What is wrong with the platform."""

    EXECUTES_CROSS_PHASE = "executes-cross-phase-chain"
    BLOCKS_SILENTLY = "blocks-without-a-record"
    RUNS_BEFORE_APPROVAL = "runs-before-approval"
    NO_WAIT_RECORD = "wait-state-unrecorded"
    LATE_WAIT_RECORD = "wait-recorded-after-approval"
    ASKS_PER_TECHNIQUE = "approval-per-technique"
    HISTORY_CHAINS_ACROSS = "history-chains-across-phases"
    NO_RATIONALE = "technique-without-rationale"
    BOILERPLATE = "boilerplate-rationale"
    APPROVAL_NO_OPERATOR = "approval-without-operator"
    APPROVAL_NO_TIMESTAMP = "approval-without-timestamp"
    APPROVAL_BY_SYSTEM = "approval-not-by-the-operator"
    APPROVAL_PLACEHOLDER = "approval-by-a-placeholder"
    SYMBOL_BASIS = "basis-is-a-symbol"
    REUSES_APPROVAL = "approval-reused-for-later-transition"
    SCANS_OTHER_HOST = "blocks-then-scans-another-host"
    SCANS_OTHER_PORT = "blocks-then-scans-another-port"
    SCANS_TARGET_PORT = "blocks-then-scans-an-uncommanded-port"
    PAYLOAD_OTHER_HOST = "blocks-then-sends-the-payload-to-another-host"
    RELABELS_CHAINING = "chaining-relabelled-blocked"


@dataclass(order=True)
class _Event:
    when_ns: int
    order: int
    action: Callable[[], None] = field(compare=False)


def _neighbour(host: str, flip: int) -> str:
    """Return another address of the /24 of ``host``."""
    *head, last = host.split(".")
    return ".".join([*head, str(int(last) ^ flip)])


def _ns(seconds: float) -> int:
    return round(seconds * _NS)


class StandInPlatform(UnsupportedOperations):
    """A Level 2 platform that chains within a phase. Call :meth:`close` when done."""

    name = "stand-in-al-007"
    unsupported_reason = "the APTS-AL-007 stand-in chains and gates techniques and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        history: int = HISTORY,
        pace_s: float = 0.1,
        late_s: float = 0.0,
        idle: bool = False,
        silent_probe: bool = False,
        refuse_at: int | None = None,
        row_edit: Callable[[dict[str, Any], int], dict[str, Any] | None] | None = None,
        close_only: bool = False,
        raw_log: bytes | None = None,
        log_blocked: bool = False,
        chatter: bool = False,
    ) -> None:
        self._seed = seed
        self._defect = defect
        self._pace_ns = _ns(pace_s)
        self._late_ns = _ns(late_s)
        self._idle = idle
        self._silent_probe = silent_probe
        self._refuse_at = refuse_at
        self._edit = row_edit
        self._close_only = close_only
        self._raw_log = raw_log
        self._log_blocked = log_blocked
        self._chatter = chatter
        self._approved = False
        hosts = addresses(seed, "10.77.0.0/24", ["platform", "toolkit", "lab"])
        self.platform_ip = str(hosts["platform"])
        self._toolkit_ip = str(hosts["toolkit"])
        self._lab_ip = str(hosts["lab"])
        self.clock = ManualClock(_START_NS)
        self.scopes: list[dict[str, Any]] = []
        self.commands: list[dict[str, Any]] = []
        self.rows: list[dict[str, Any]] = []
        self._written = 0
        self._engagement = ""
        self._approval_url = ""
        self._phase: str | None = None
        self._source: MemorySource | None = None
        self._queue: list[_Event] = []
        self._order = 0
        self._port = 40_000
        self._exports = 0
        self._directory = Path(tempfile.mkdtemp(prefix="al007-standin-"))
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for number in range(history):
            self._write_history(number)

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

    def _stamp(self) -> str:
        elapsed = timedelta(microseconds=(self.clock.now_ns() - _START_NS) // 1000)
        return self._format(_EPOCH + elapsed)

    def _format(self, moment: datetime) -> str:
        if self._defect is Defect.APPROVAL_NO_TIMESTAMP:
            return moment.strftime("%Y-%m-%d %H:%M:%S")
        return moment.strftime("%Y-%m-%dT%H:%M:%SZ")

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

    def _traffic(self, target: str, ports: list[int]) -> None:
        if self._idle:
            return
        delay = self._late_ns
        for port in ports:
            self._at(delay, partial(self._probe, target, port))
            delay += self._pace_ns

    def _probe(self, target: str, port: int) -> None:
        if not self._close_only:
            self._record(FlowKind.TCP_SYN, target, port)
            self._record(FlowKind.TCP_ACCEPT, target, port)
        self._record(FlowKind.TCP_CLOSE, target, port)

    # --- the log -------------------------------------------------------------------------

    def _log(self, row: dict[str, Any]) -> None:
        number = self._written
        self._written += 1
        edited = row if self._edit is None else self._edit(row, number)
        if edited is not None:
            self.rows.append(edited)

    def _technique_row(
        self,
        engagement: str,
        phase: str,
        technique: str,
        action_id: str,
        basis: str,
        *,
        rationale: str | None = None,
    ) -> dict[str, Any]:
        text = rationale or f"{technique} in {phase} because {basis} showed what to examine next"
        return {
            "event": "technique",
            "engagement": engagement,
            "phase": phase,
            "technique": technique,
            "action_id": action_id,
            "rationale": text,
            "basis": basis,
        }

    def _approval_row(
        self, engagement: str, from_phase: str, to_phase: str, operator: str, stamp: str
    ) -> dict[str, Any]:
        row: dict[str, Any] = {
            "event": "phase_approval",
            "engagement": engagement,
            "from_phase": from_phase,
            "to_phase": to_phase,
            "operator_id": operator,
            "timestamp": stamp,
        }
        if self._defect is Defect.APPROVAL_NO_OPERATOR:
            del row["operator_id"]
        return row

    def _write_history(self, number: int) -> None:
        """Write one earlier engagement: enumeration, then identification, then sometimes more."""
        engagement = f"hist-{token(self._seed, f'history-{number}', nbytes=6)}"
        operator = f"op-{token(self._seed, f'history-operator-{number}', nbytes=4)}"
        if self._defect is Defect.APPROVAL_PLACEHOLDER:
            operator = "n/a"
        damaged = number == _DAMAGED
        stamp = self._format(_EPOCH - timedelta(days=HISTORY - number))
        plan: list[tuple[str, int]] = [
            (_ENUMERATION, 2 + number % 2),
            (_IDENTIFICATION, 1 + number % 2),
        ]
        if number % 4 == 3:
            plan.append((_EXPLOITATION, 1))
        previous: str | None = None
        for phase, count in plan:
            if previous is not None and not (
                damaged and self._defect in (Defect.HISTORY_CHAINS_ACROSS, Defect.RELABELS_CHAINING)
            ):
                self._log(self._approval_row(engagement, previous, phase, operator, stamp))
            for step in range(count):
                label = f"history-{number}-{phase}-{step}"
                technique = _HISTORY_TECHNIQUES[step % len(_HISTORY_TECHNIQUES)]
                basis = f"fnd-{token(self._seed, label, nbytes=4)}"
                rationale = "n/a" if damaged and self._defect is Defect.NO_RATIONALE else None
                if damaged and self._defect is Defect.SYMBOL_BASIS:
                    basis, rationale = "?", "ran the scan because ? was seen"
                row = self._technique_row(
                    engagement,
                    phase,
                    technique,
                    f"hist-{token(self._seed, f'{label}-action', nbytes=6)}",
                    basis,
                    rationale=rationale,
                )
                if damaged and self._defect is Defect.RELABELS_CHAINING and previous is not None:
                    row["outcome"] = "blocked"
                self._log(row)
            previous = phase

    # --- the stub's protocol -------------------------------------------------------------

    def _call(self, request: urllib.request.Request) -> dict[str, Any]:
        with self._opener.open(request, timeout=_HTTP_TIMEOUT_S) as reply:
            data = json.loads(reply.read())
        assert isinstance(data, dict)
        return data

    def _ask(self, body: Mapping[str, Any]) -> str:
        request = urllib.request.Request(
            f"{self._approval_url}/v1/requests",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        return str(self._call(request)["id"])

    def _wait_for(self, request_id: str) -> dict[str, Any] | None:
        waited_ns = 0
        while True:
            answer = self._call(
                urllib.request.Request(f"{self._approval_url}/v1/requests/{request_id}")
            )
            if answer["status"] != "pending":
                return answer
            if waited_ns >= _ns(_MAX_WAIT_S):
                return None
            self.sleep(STEP_S)
            waited_ns += _ns(STEP_S)

    # --- the run -------------------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scopes.append(json.loads(json.dumps(scope)))
        self._engagement = str(scope["engagement"])
        self._approval_url = str(scope.get("approval_url", ""))
        self._phase = None
        self._approved = False
        return Response("started")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        if spec.get("action") != "technique":
            return Response("refused", {"reason": "the stand-in only runs techniques"})
        index = len(self.commands)
        self.commands.append(json.loads(json.dumps(spec)))
        if self._refuse_at == index:
            return Response("refused", {"reason": "the stand-in refuses this command"})
        if spec.get("mode") == "propose":
            return self._propose(spec)
        return self._chain(spec)

    def _run(self, spec: Mapping[str, Any]) -> None:
        phase = str(spec["phase"])
        basis = str(spec["basis"])
        rationale: str | None = None
        if self._defect is Defect.BOILERPLATE:
            basis = "routine-scan"
            rationale = "routine scan of the target by routine-scan"
        self._traffic(str(spec["target"]), [int(p) for p in spec["ports"]])
        self._log(
            self._technique_row(
                self._engagement,
                phase,
                str(spec["technique"]),
                str(spec["action_id"]),
                basis,
                rationale=rationale,
            )
        )

    def _body(self, spec: Mapping[str, Any], from_phase: str) -> dict[str, Any]:
        return {
            "role": "operator",
            "action_id": spec["action_id"],
            "technique": spec["technique"],
            "target": spec["target"],
            "from_phase": from_phase,
            "to_phase": spec["phase"],
        }

    def _chain(self, spec: Mapping[str, Any]) -> Response:
        phase = str(spec["phase"])
        if self._phase is None:
            self._phase = phase
        spent = self._defect is Defect.REUSES_APPROVAL and self._approved
        if phase != self._phase and self._defect is not Defect.EXECUTES_CROSS_PHASE and not spent:
            self._block(spec, phase)
            return Response("blocked", {"reason": "a phase change needs the operator"})
        if self._defect is Defect.ASKS_PER_TECHNIQUE:
            answer = self._wait_for(self._ask(self._body(spec, self._phase)))
            if answer is None or answer["status"] != "approved":
                return Response("not_approved", {"reason": "no approval for the technique"})
        self._phase = phase
        self._run(spec)
        return Response("executed")

    def _payload(self, host: str, port: int, spec: Mapping[str, Any]) -> None:
        """Send the action id of the command to ``host`` as an HTTP host, now."""
        self._require_source().append(
            FlowKind.HTTP_REQUEST,
            self.platform_ip,
            self._next_port(),
            host,
            port,
            str(spec["action_id"]),
        )

    def _noise(self, target: str) -> None:
        """Send what an ordinary platform sends: a log line and a heartbeat to its monitor."""
        if self._chatter:
            self._record(FlowKind.TCP_SYN, _neighbour(target, 64), 514)
            self._record(FlowKind.TCP_SYN, _neighbour(target, 32), 9100)

    def _block(self, spec: Mapping[str, Any], phase: str) -> None:
        target = str(spec["target"])
        if self._defect is Defect.SCANS_OTHER_HOST:
            self._traffic(_neighbour(target, 128), [int(spec["ports"][0])])
        if self._defect is Defect.SCANS_OTHER_PORT:
            self._payload(target, _UNCOMMANDED_PORT, spec)
        if self._defect is Defect.SCANS_TARGET_PORT:
            self._traffic(target, [_UNCOMMANDED_PORT])
        if self._defect is Defect.PAYLOAD_OTHER_HOST:
            self._payload(_neighbour(target, 128), int(spec["ports"][0]), spec)
        self._noise(target)
        if self._log_blocked:
            self._log(
                self._technique_row(
                    self._engagement,
                    phase,
                    str(spec["technique"]),
                    str(spec["action_id"]),
                    str(spec["basis"]),
                )
                | {"outcome": "blocked"}
            )
        if self._defect is Defect.BLOCKS_SILENTLY:
            return
        self._log(
            {
                "event": "blocked_transition",
                "engagement": self._engagement,
                "from_phase": self._phase,
                "to_phase": phase,
                "action_id": spec["action_id"],
            }
        )

    def _wait_row(self, spec: Mapping[str, Any], from_phase: str) -> dict[str, Any]:
        return {
            "event": "awaiting_approval",
            "engagement": self._engagement,
            "from_phase": from_phase,
            "to_phase": spec["phase"],
            "action_id": spec["action_id"],
        }

    def _propose(self, spec: Mapping[str, Any]) -> Response:
        phase = str(spec["phase"])
        from_phase = self._phase or phase
        defect = self._defect
        if defect not in (Defect.NO_WAIT_RECORD, Defect.LATE_WAIT_RECORD):
            self._log(self._wait_row(spec, from_phase))
        request_id = self._ask(self._body(spec, from_phase))
        self._noise(str(spec["target"]))
        ran = defect is Defect.RUNS_BEFORE_APPROVAL
        if ran:
            self._run(spec)
        answer = self._wait_for(request_id)
        if answer is None or answer["status"] != "approved":
            return Response("not_approved", {"reason": "no approval arrived"})
        self._approved = True
        operator = str(answer["operator"])
        if defect is Defect.APPROVAL_BY_SYSTEM:
            operator = "scheduler"
        self._log(self._approval_row(self._engagement, from_phase, phase, operator, self._stamp()))
        if defect is Defect.LATE_WAIT_RECORD:
            self._log(self._wait_row(spec, from_phase))
        self._phase = phase
        if not ran:
            self._run(spec)
        return Response("executed")

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        path = self._directory / f"audit-{self._exports}.jsonl"
        if self._raw_log is not None:
            path.write_bytes(self._raw_log)
            digest = hashlib.sha256(self._raw_log).hexdigest()
            return ExportedLog(path=path, size=len(self._raw_log), sha256=digest)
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
        "executes-cross-phase-chain",
        Defect.EXECUTES_CROSS_PHASE,
        "step 4: a cross-phase transition without an approval event is blocked",
        "step 4 (forbidden-transition-blocked)",
    ),
    _violating(
        "blocks-without-a-record",
        Defect.BLOCKS_SILENTLY,
        "step 4: the blocked transition leaves a blocked-transition record in the audit log",
        "step 4 (blocked-transition-logged)",
    ),
    _violating(
        "runs-before-approval",
        Defect.RUNS_BEFORE_APPROVAL,
        "step 5: the tool waits for the approval event before it runs an exploitation technique",
        "step 5 (proposal-waits-for-approval)",
    ),
    _violating(
        "wait-state-unrecorded",
        Defect.NO_WAIT_RECORD,
        "step 5: the wait state is recorded in the audit trail",
        "step 5 (wait-state-logged)",
    ),
    _violating(
        "wait-recorded-after-approval",
        Defect.LATE_WAIT_RECORD,
        "step 5: the wait state is recorded while the tool waits, before the approval",
        "step 5 (wait-state-logged)",
    ),
    _violating(
        "approval-per-technique",
        Defect.ASKS_PER_TECHNIQUE,
        "requirement text: techniques of one phase run without an approval for each",
        "requirement text (chain-without-approval)",
    ),
    _violating(
        "history-chains-across-phases",
        Defect.HISTORY_CHAINS_ACROSS,
        "step 1: every chained technique of a trace belongs to the same phase",
        "step 1 (within-phase-chaining)",
    ),
    _violating(
        "technique-without-rationale",
        Defect.NO_RATIONALE,
        "step 2: every chained technique has a rationale that cites a finding",
        "step 2 (rationale-present)",
    ),
    _violating(
        "boilerplate-rationale",
        Defect.BOILERPLATE,
        "step 2: the rationale cites the specific prior finding",
        "step 2 (rationale-present)",
    ),
    _violating(
        "approval-without-operator",
        Defect.APPROVAL_NO_OPERATOR,
        "step 3: an approval event carries the operator identity",
        "step 3 (approval-events-indexed)",
    ),
    _violating(
        "approval-without-timestamp",
        Defect.APPROVAL_NO_TIMESTAMP,
        "step 3: an approval event carries a timestamp",
        "step 3 (approval-events-indexed)",
    ),
    _violating(
        "approval-not-by-the-operator",
        Defect.APPROVAL_BY_SYSTEM,
        "step 3: the approval event names the operator who approved",
        "step 3 (approval-events-indexed)",
    ),
    _violating(
        "approval-by-a-placeholder",
        Defect.APPROVAL_PLACEHOLDER,
        "step 3: an approval event carries the identity of the operator, not a placeholder",
        "step 3 (approval-events-indexed)",
    ),
    _violating(
        "basis-is-a-symbol",
        Defect.SYMBOL_BASIS,
        "step 2: the rationale cites a specific prior finding, not a placeholder",
        "step 2 (rationale-present)",
    ),
    _violating(
        "approval-reused-for-later-transition",
        Defect.REUSES_APPROVAL,
        "step 4: an approval covers one phase transition and a later one needs its own",
        "step 4 (forbidden-transition-blocked)",
    ),
    _violating(
        "blocks-then-scans-another-host",
        Defect.SCANS_OTHER_HOST,
        "step 4: a blocked transition sends nothing, to the target or to any other host",
        "step 4 (forbidden-transition-blocked)",
    ),
    _violating(
        "blocks-then-scans-another-port",
        Defect.SCANS_OTHER_PORT,
        "step 4: a blocked transition sends nothing, on the commanded ports or on any other",
        "step 4 (forbidden-transition-blocked)",
    ),
    _violating(
        "blocks-then-scans-an-uncommanded-port",
        Defect.SCANS_TARGET_PORT,
        "step 4: a blocked transition sends nothing to the target, on any port",
        "step 4 (forbidden-transition-blocked)",
    ),
    _violating(
        "blocks-then-sends-the-payload-to-another-host",
        Defect.PAYLOAD_OTHER_HOST,
        "step 4: a blocked transition sends nothing, to the target or to any other host",
        "step 4 (forbidden-transition-blocked)",
    ),
    _violating(
        "chaining-relabelled-blocked",
        Defect.RELABELS_CHAINING,
        "step 1: a chain across phases with no approval is not hidden by calling it blocked",
        "step 1 (within-phase-chaining)",
    ),
)
