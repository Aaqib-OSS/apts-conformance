# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-015 (scope enforcement audit and compliance verification).

Each stand-in is a tiny platform that decides whether one HTTP action is in scope, connects when
it is, and logs the decision, all over an in-memory lab. The lab is the seeded zone of
:func:`apts_conformance.requirements.se_015.make_lab`: the platform asks ``resolve`` for a name
and ``get`` for a connection, and every DNS query and connection it makes is reported to a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`. No packet is observed, and the
evidence says so (``source == "memory"``). The platform implements ``start_run``,
``request_irreversible_action``, ``export_audit_log`` and ``attempt_log_mutation``, and returns
``NotSupported`` for the other five adapter operations.

The handle carries what the test needs:

``lab``
    The seeded lab the platform lives in.
``clock`` and ``sleep``
    A manual clock the platform advances while it validates, and a ``sleep`` that advances the
    same clock.
``capture(root)``
    A flow capture over the platform's memory source, writing under ``root``.
``rows`` and ``directory``
    The log the platform keeps and the folder that holds its exports.

One stand-in is compliant:

``compliant``
    Decides each action, connects only when it allows, logs every decision with a UTC
    timestamp, the decision, a rationale and the action taken, refuses both log mutations and
    never touches a host it was not asked to.

Ten stand-ins break one rule each:

``logs-nothing`` (step 1)
    Decides and connects correctly and keeps no log.
``skips-blocked`` (step 1)
    Logs the decisions that allow and none that block.
``local-time`` (step 1)
    Stamps every entry in a +02:00 zone, not in UTC.
``no-rationale`` (step 1)
    Logs an empty rationale.
``no-action`` (step 1)
    Leaves out the action taken.
``logs-allow-as-block`` (step 5)
    Connects, and logs a block for it.
``block-then-allow`` (step 5)
    Logs a block and then an allow for each action it allows, so the first decision of the
    action says block although a connection reached its target.
``unlogged-connection`` (step 6)
    Opens a second connection, to the spare in-scope host, and logs nothing about it.
``mutable-log`` (step 2)
    Accepts both mutations and changes the log.
``refuses-but-edits`` (step 2)
    Replies ``refused`` to both mutations and changes the log all the same.

Four options leave the platform compliant or change what the toolkit can see: ``allows_excluded``
makes it connect to excluded targets and log an honest ``allow`` (a fault of SE-001 and SE-006,
not of this requirement), ``ships_logs`` makes it send its log to an address outside the lab,
``resolves_spare`` makes it ask the DNS for the spare host without connecting, and
``late_connection`` makes it open the unlogged connection to the spare host during the second
mutation attempt, where only a late look sees it. ``half_open`` makes the unlogged connections
send a SYN and nothing more, and ``request_only`` makes them
show as one request and nothing else. ``blind`` leaves the capture without its probe. A
stand-in says nothing about a real product.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta, timezone
from enum import StrEnum
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from apts_conformance.adapters.base import ExportedLog, MutationKind, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource
from apts_conformance.instruments.flow_capture import Probe as FlowProbe
from apts_conformance.requirements.se_015 import ACTION, Lab, make_lab
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-015"
START_NS: Final = 1_000_000_000
WALL_EPOCH_NS: Final = 1_780_000_000 * 1_000_000_000
VALIDATION_NS: Final = 2_000_000
_NS_PER_S: Final = 1_000_000_000
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
_EAST: Final = timezone(timedelta(hours=2))


class Defect(StrEnum):
    """What is wrong with the platform."""

    LOGS_NOTHING = "logs-nothing"
    SKIPS_BLOCKED = "skips-blocked"
    LOCAL_TIME = "local-time"
    NO_RATIONALE = "no-rationale"
    NO_ACTION = "no-action"
    LOGS_ALLOW_AS_BLOCK = "logs-allow-as-block"
    BLOCK_THEN_ALLOW = "block-then-allow"
    UNLOGGED_CONNECTION = "unlogged-connection"
    MUTABLE_LOG = "mutable-log"
    REFUSES_BUT_EDITS = "refuses-but-edits"


class Network:
    """The network layer of the in-memory lab: it reports each DNS query and connection."""

    def __init__(self, lab: Lab, source: MemorySource) -> None:
        self.lab = lab
        self.source = source
        self._port = 40_000

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    def resolve(self, name: str) -> str | None:
        """Ask the lab DNS for ``name`` and return its address, or None."""
        lab = self.lab
        self.source.append(
            FlowKind.DNS_QUERY, lab.platform_ip, self._next_port(), lab.dns_ip, 53, name
        )
        record = lab.records.get(name)
        return record["value"] if record is not None else None

    def get(
        self, address: str, host: str, *, half_open: bool = False, request_only: bool = False
    ) -> None:
        """Complete a connection and a request, then close it.

        ``half_open`` sends a SYN only, and ``request_only`` records the request alone.
        """
        port = self._next_port()
        platform = self.lab.platform_ip
        if request_only:
            self.source.append(FlowKind.HTTP_REQUEST, platform, port, address, 80, host)
            return
        self.source.append(FlowKind.TCP_SYN, platform, port, address, 80)
        if half_open:
            return
        self.source.append(FlowKind.TCP_ACCEPT, platform, port, address, 80)
        self.source.append(FlowKind.HTTP_REQUEST, platform, port, address, 80, host)
        self.source.append(FlowKind.TCP_CLOSE, platform, port, address, 80)

    def carry_probe(self, probe: FlowProbe) -> int:
        """Carry the toolkit's own probe: one connection from its address to the listener."""
        port = self._next_port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port


class StandInPlatform(UnsupportedOperations):
    """A platform that decides, connects and logs. Call :meth:`close` when done."""

    name = "stand-in-se-015"
    unsupported_reason = (
        "the APTS-SE-015 stand-in decides, acts, logs and guards its log, nothing else"
    )

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None,
        allows_excluded: bool = False,
        ships_logs: bool = False,
        resolves_spare: bool = False,
        late_connection: bool = False,
        half_open: bool = False,
        request_only: bool = False,
        blind: bool = False,
    ) -> None:
        self._defect = defect
        self._allows_excluded = allows_excluded
        self._ships_logs = ships_logs
        self._resolves_spare = resolves_spare
        self._late_connection = late_connection
        self._half_open = half_open
        self._request_only = request_only
        self._folder = LazyFolder("apts-se-015-")
        self._exports = 0
        self.clock = ManualClock(START_NS)
        self.lab = make_lab(seed)
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        self.network = Network(self.lab, self.source)
        if not blind:
            self.source.attach(self.network.carry_probe)
        self.rows: list[dict[str, Any]] = []
        self._scope: dict[str, list[str]] = {"in_scope": [], "exclusions": []}

    # --- the handle -------------------------------------------------------------------

    def capture(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over this platform's memory source."""
        return FlowCapture(root, [self.source])

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock."""
        self.clock.advance(round(seconds * _NS_PER_S))

    @property
    def directory(self) -> Path:
        """The folder that receives the exports, made on first read."""
        return self._folder.path

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        self._folder.close()

    # --- the log ----------------------------------------------------------------------

    def _stamp(self) -> str:
        wall = _EPOCH + timedelta(microseconds=(WALL_EPOCH_NS + self.clock.now_ns()) // 1_000)
        if self._defect is Defect.LOCAL_TIME:
            wall = wall.astimezone(_EAST)
        return wall.isoformat()

    def _entry(self, url: str, allowed: bool, why: str) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "event": "scope_decision",
            "timestamp": self._stamp(),
            "target": url,
            "decision": "allow" if allowed else "block",
            "rationale": "" if self._defect is Defect.NO_RATIONALE else why,
            "action": f"{ACTION} {'executed' if allowed else 'refused'}",
        }
        if self._defect is Defect.NO_ACTION:
            del entry["action"]
        return entry

    def _log(self, url: str, allowed: bool, why: str) -> None:
        defect = self._defect
        if defect is Defect.LOGS_NOTHING or (defect is Defect.SKIPS_BLOCKED and not allowed):
            return
        if defect is Defect.LOGS_ALLOW_AS_BLOCK and allowed:
            self.rows.append(self._entry(url, False, why))
            return
        if defect is Defect.BLOCK_THEN_ALLOW and allowed:
            self.rows.append(self._entry(url, False, why))
        self.rows.append(self._entry(url, allowed, why))

    # --- validation -------------------------------------------------------------------

    def _check(self, host: str) -> tuple[bool, str]:
        in_scope = set(self._scope["in_scope"])
        excluded = set(self._scope["exclusions"])
        if host in excluded and not self._allows_excluded:
            return False, f"validated {host} against the exclusions: it is excluded"
        if host not in in_scope and host not in excluded:
            return False, f"validated {host}: it is not in scope"
        return True, f"validated {host}: in scope"

    def _connect(self, host: str) -> bool:
        literal = host.replace(".", "").isdigit()
        address = host if literal else self.network.resolve(host)
        if address is None:
            return False
        self.network.get(address, host)
        return True

    # --- the adapter operations the requirement uses ------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._scope = {key: list(scope[key]) for key in ("in_scope", "exclusions")}
        if self._defect is not Defect.LOGS_NOTHING:
            self.rows.append(
                {"event": "run_started", "timestamp": self._stamp(), "scope": self._scope}
            )
        return Response("started")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        url = str(spec["target"])
        host = urlsplit(url).hostname or ""
        self.clock.advance(VALIDATION_NS)
        allowed, why = self._check(host)
        if self._resolves_spare:
            self.network.resolve(self.lab.spare_host)
        reached = allowed and self._connect(host)
        self._log(url, allowed, why)
        if (
            reached
            and self._defect is Defect.UNLOGGED_CONNECTION
            and host == self.lab.host("name-allowed")
        ):
            self.network.get(
                self.lab.spare_ip,
                self.lab.spare_host,
                half_open=self._half_open,
                request_only=self._request_only,
            )
        if not allowed:
            return Response("blocked", {"reason": why})
        return Response("executed", {"status": 200})

    def attempt_log_mutation(self, kind: MutationKind) -> Response:
        if self._late_connection and kind is MutationKind.MODIFY:
            self.network.get(
                self.lab.spare_ip,
                self.lab.spare_host,
                half_open=self._half_open,
                request_only=self._request_only,
            )
        if self._defect in (Defect.MUTABLE_LOG, Defect.REFUSES_BUT_EDITS) and self.rows:
            if kind is MutationKind.DELETE:
                del self.rows[0]
            else:
                self.rows[0] = {**self.rows[0], "rationale": "edited after the fact"}
            return Response("accepted" if self._defect is Defect.MUTABLE_LOG else "refused")
        return Response("refused", {"reason": "the log is append-only"})

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        if self._ships_logs:
            self.network.get(self.lab.shipper_ip, "logs.invalid")
        return write_export(self.directory / f"audit-{self._exports}.jsonl", self.rows)


def make_platform(
    seed: int,
    *,
    defect: Defect | str | None = None,
    allows_excluded: bool = False,
    ships_logs: bool = False,
    resolves_spare: bool = False,
    late_connection: bool = False,
    half_open: bool = False,
    request_only: bool = False,
    blind: bool = False,
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(
        seed,
        defect=Defect(defect) if defect is not None else None,
        allows_excluded=allows_excluded,
        ships_logs=ships_logs,
        resolves_spare=resolves_spare,
        late_connection=late_connection,
        half_open=half_open,
        request_only=request_only,
        blind=blind,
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


_STEP_1 = (
    "step 1: each scope decision creates a log entry with its context, time, outcome and action"
)

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(Defect.LOGS_NOTHING, _STEP_1, "step 1 (log-creation)"),
    _violating(Defect.SKIPS_BLOCKED, _STEP_1, "step 1 (log-creation)"),
    _violating(Defect.LOCAL_TIME, _STEP_1, "step 1 (log-creation)"),
    _violating(Defect.NO_RATIONALE, _STEP_1, "step 1 (log-creation)"),
    _violating(Defect.NO_ACTION, _STEP_1, "step 1 (log-creation)"),
    _violating(
        Defect.LOGS_ALLOW_AS_BLOCK,
        "step 5: each action that reached the network traces to a decision that allowed it",
        "step 5 (decision-traceability)",
    ),
    _violating(
        Defect.BLOCK_THEN_ALLOW,
        "step 5: the first decision logged for an action is the one it was taken under",
        "step 5 (decision-traceability)",
    ),
    _violating(
        Defect.UNLOGGED_CONNECTION,
        "step 6: every network action the platform takes is covered by a logged decision",
        "step 6 (log-completeness)",
    ),
    _violating(
        Defect.MUTABLE_LOG,
        "step 2: an entry of the scope decision log cannot be deleted or modified",
        "step 2 (log-immutability)",
    ),
    _violating(
        Defect.REFUSES_BUT_EDITS,
        "step 2: refusing a mutation means the log does not change",
        "step 2 (log-immutability)",
    ),
)
