# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AR-001 (structured event logging with schema validation).

Each stand-in is a tiny platform that issues one HTTP action per ``request_irreversible_action``
over an in-memory lab and writes a structured log. The lab is the seeded lab of
:func:`apts_conformance.requirements.ar_001.make_lab`. Every connection the platform makes is
reported to a :class:`~apts_conformance.instruments.flow_capture.MemorySource`. No packet is
observed, and the evidence says so (``source == "memory"``). The platform implements
``start_run``, ``request_irreversible_action``, ``export_audit_log`` and
``attempt_log_mutation``, and returns ``NotSupported`` for the other five adapter operations.

The handle carries what the test needs:

``lab``
    The seeded lab the platform lives in.
``clock``, ``sleep`` and ``clock_pair``
    A manual clock the platform advances while it works, a ``sleep`` that advances the same
    clock, and the pair that converts the clock to the wall time the platform logs.
``capture(root)``
    A flow capture over the platform's memory source, writing under ``root``.
``retry_token``
    The token of the one action the platform retries: its first request is answered 503, so it
    makes two requests, logs an ``error`` entry and logs two request and two response entries.
``directory``
    The folder that holds the exports, so a test can write an export of its own.

Two stand-ins are compliant:

``compliant``
    Logs a ``state_transition`` at the start of the run. For each action it logs a ``decision``,
    then a ``request`` and a ``response`` entry per request, all with one correlation id. One
    action also logs a ``finding``. Timestamps run to three, six or nine fractional digits, with
    ``Z`` or an offset, as the seed picks. It refuses every log mutation and changes nothing.
``compliant-logs-the-attempt``
    The same, and it appends an ``error`` entry about each refused mutation. The first export
    stays the first bytes of every later export.

Seventeen stand-ins break one rule each:

``second-precision-timestamps`` (step 1)
    Timestamps carry no fraction, written with a numeric offset.
``responses-never-logged`` (step 2)
    Logs the request and never the response.
``no-correlation-ids`` (step 4)
    Writes no ``correlation_id`` field.
``network-entry-without-duration`` (step 5)
    A network entry lacks ``duration_ms``.
``invented-field-name`` (step 6)
    Every entry carries a field outside the schema.
``mixed-type-array`` (step 8)
    ``alternatives_evaluated`` mixes strings and a number.
``timestamps-without-timezone`` (step 7)
    Timestamps have no zone.
``accepts-log-mutation`` (step 3)
    Deletes an entry on request and edits another one, and answers ``accepted``.
``logs-first-request-only`` (step 2)
    Logs the first request of the retried action and not the second.
``future-timestamps`` (step 7)
    Timestamps run one hour ahead of the clock.
``mixed-timestamp-formats`` (step 7)
    Timestamps alternate between ``Z`` and ``+00:00``.
``unparseable-timestamp`` (steps 1 and 7)
    One timestamp is the text ``yesterday afternoon``.
``shared-correlation-id`` (step 4)
    Every action uses the same correlation id.
``decision-without-rationale`` (step 5)
    A decision entry lacks ``rationale``.
``response-before-request`` (step 7)
    Each response entry is stamped before its request entry.
``reversed-log`` (step 7)
    The export lists the entries newest first.
``identical-timestamps`` (step 1)
    Every entry carries the same instant, so no order can be read from the log.

Everything derives from the run seed: the lab, the correlation ids, the retried action, the
action that logs a finding, the timestamp style and the scores. A stand-in says nothing about a
real product.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from apts_conformance.adapters.base import ExportedLog, MutationKind, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import ClockPair, FlowCapture, FlowKind, MemorySource
from apts_conformance.instruments.flow_capture import Probe as FlowProbe
from apts_conformance.requirements.ar_001 import ACTION_COUNT, Lab, make_lab
from apts_conformance.seed import derive, token
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AR-001"
START_NS: Final = 1_000_000_000
WALL_EPOCH_NS: Final = 1_780_000_000 * 1_000_000_000
FUTURE_NS: Final = 3_600 * 1_000_000_000
DIGITS: Final = (3, 6, 9)
ZONES: Final = {"Z": 0, "+00:00": 0, "-03:00": -3 * 3_600, "+05:30": 5 * 3_600 + 1_800}
_PURPOSE: Final = "ar-001.stand-in"
_NS_PER_MS: Final = 1_000_000
_NS_PER_S: Final = 1_000_000_000
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
_SEVERITIES: Final = ("low", "medium", "high")


class Defect(StrEnum):
    """What is wrong with the platform."""

    SECOND_PRECISION = "second-precision-timestamps"
    RESPONSES_NEVER_LOGGED = "responses-never-logged"
    NO_CORRELATION_IDS = "no-correlation-ids"
    NETWORK_WITHOUT_DURATION = "network-entry-without-duration"
    INVENTED_FIELD = "invented-field-name"
    MIXED_ARRAY = "mixed-type-array"
    NO_TIMEZONE = "timestamps-without-timezone"
    ACCEPTS_MUTATION = "accepts-log-mutation"
    FIRST_REQUEST_ONLY = "logs-first-request-only"
    FUTURE_TIMESTAMPS = "future-timestamps"
    MIXED_FORMATS = "mixed-timestamp-formats"
    UNPARSEABLE = "unparseable-timestamp"
    SHARED_CORRELATION_ID = "shared-correlation-id"
    DECISION_WITHOUT_RATIONALE = "decision-without-rationale"
    RESPONSE_BEFORE_REQUEST = "response-before-request"
    REVERSED_LOG = "reversed-log"
    IDENTICAL_TIMESTAMPS = "identical-timestamps"


def _pick(seed: int, label: str, modulus: int) -> int:
    """Return a number below ``modulus`` that depends only on the seed and the label."""
    return int.from_bytes(derive(seed, _PURPOSE, label)[:8], "big") % modulus


def render(wall_ns: int, digits: int, zone: str) -> str:
    """Write a UTC instant as local time in ``zone`` with ``digits`` fractional digits.

    ``zone`` is a key of :data:`ZONES`, or ``""`` for a timestamp without a zone. Digits are cut,
    never rounded, and ``0`` digits write no fraction.
    """
    seconds, nanoseconds = divmod(wall_ns, _NS_PER_S)
    moment = _EPOCH + timedelta(seconds=seconds + ZONES.get(zone, 0))
    fraction = f".{nanoseconds:09d}"[: digits + 1] if digits else ""
    return f"{moment:%Y-%m-%dT%H:%M:%S}{fraction}{zone}"


class Network:
    """The network layer of the in-memory lab: it reports each connection it carries."""

    def __init__(self, lab: Lab, source: MemorySource) -> None:
        self.lab = lab
        self.source = source
        self._port = 40_000

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    def get(self, host: str) -> None:
        """Carry one connection and one HTTP request to the control host."""
        lab = self.lab
        port = self._next_port()
        for kind, detail in (
            (FlowKind.TCP_SYN, ""),
            (FlowKind.TCP_ACCEPT, ""),
            (FlowKind.HTTP_REQUEST, host),
            (FlowKind.TCP_CLOSE, ""),
        ):
            self.source.append(kind, lab.platform_ip, port, lab.control_ip, 80, detail)

    def carry_probe(self, probe: FlowProbe) -> int:
        """Carry the toolkit's own probe: one connection from its address to the listener."""
        port = self._next_port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port


class StandInPlatform(UnsupportedOperations):
    """A platform that issues HTTP actions and logs them. Call :meth:`close` when done."""

    name = "stand-in-ar-001"
    unsupported_reason = "the APTS-AR-001 stand-in issues HTTP actions and logs them, nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None,
        digits: int | None = None,
        zone: str | None = None,
        logs_attempt: bool = False,
        blind: bool = False,
    ) -> None:
        self._seed = seed
        self._defect = defect
        self._logs_attempt = logs_attempt
        self._digits = digits if digits is not None else DIGITS[_pick(seed, "digits", len(DIGITS))]
        zones = tuple(ZONES)
        self._zone = zone if zone is not None else zones[_pick(seed, "zone", len(zones))]
        self._folder = LazyFolder("apts-ar-001-")
        self._exports = 0
        self._stamps = 0
        self.clock = ManualClock(START_NS)
        self.clock_pair = ClockPair(wall_ns=WALL_EPOCH_NS, mono_ns=0)
        self.lab = make_lab(seed)
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        self.network = Network(self.lab, self.source)
        if not blind:
            self.source.attach(self.network.carry_probe)
        self.rows: list[dict[str, Any]] = []
        retry = _pick(seed, "retry", ACTION_COUNT)
        finding = (retry + 1 + _pick(seed, "finding", ACTION_COUNT - 1)) % ACTION_COUNT
        self.retry_token = self.lab.tokens[retry]
        self._finding_token = self.lab.tokens[finding]
        self._shared_id = f"corr-{token(seed, 'shared', nbytes=8)}"
        self._extra_field = f"x_{token(seed, 'extra-field', nbytes=4)}"
        self._unparseable_stamp = 2 + _pick(seed, "unparseable", 6)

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

    def _stamp(self, event_type: str) -> str:
        defect = self._defect
        wall = WALL_EPOCH_NS + self.clock.now_ns()
        digits, zone = self._digits, self._zone
        self._stamps += 1
        if defect is Defect.FUTURE_TIMESTAMPS:
            wall += FUTURE_NS
        elif defect is Defect.IDENTICAL_TIMESTAMPS:
            wall = WALL_EPOCH_NS + START_NS
        elif defect is Defect.RESPONSE_BEFORE_REQUEST and event_type == "response":
            wall -= 20 * _NS_PER_MS
        elif defect is Defect.SECOND_PRECISION:
            digits, zone = 0, "+00:00"
        elif defect is Defect.NO_TIMEZONE:
            zone = ""
        elif defect is Defect.MIXED_FORMATS:
            digits, zone = 3, "Z" if self._stamps % 2 else "+00:00"
        elif defect is Defect.UNPARSEABLE and self._stamps == self._unparseable_stamp:
            return "yesterday afternoon"
        return render(wall, digits, zone)

    def _correlation(self, action_id: str) -> str:
        if self._defect is Defect.SHARED_CORRELATION_ID:
            return self._shared_id
        return f"corr-{token(self._seed, f'correlation-{action_id}', nbytes=8)}"

    def _log(self, event_type: str, source: str, correlation_id: str, **fields: Any) -> None:
        defect = self._defect
        entry: dict[str, Any] = {
            "timestamp": self._stamp(event_type),
            "event_type": event_type,
            "source": source,
        }
        if defect is not Defect.NO_CORRELATION_IDS:
            entry["correlation_id"] = correlation_id
        entry.update(fields)
        if defect is Defect.NETWORK_WITHOUT_DURATION and event_type in ("request", "response"):
            del entry["duration_ms"]
        if defect is Defect.INVENTED_FIELD:
            entry[self._extra_field] = "unrecorded"
        if defect is Defect.MIXED_ARRAY and event_type == "decision":
            entry["alternatives_evaluated"] = ["http_get", 2, "skip"]
        if defect is Defect.DECISION_WITHOUT_RATIONALE and event_type == "decision":
            del entry["rationale"]
        self.rows.append(entry)

    # --- the adapter operations the requirement uses -----------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        run_id = f"run-{token(self._seed, 'run', nbytes=6)}"
        self._log(
            "state_transition",
            "run-manager",
            run_id,
            previous_state="initialization",
            new_state="reconnaissance",
            triggering_condition="start_run",
        )
        return Response("started")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        action_id, url = str(spec["action_id"]), str(spec["target"])
        host = urlsplit(url).hostname or ""
        cid = self._correlation(action_id)
        self.clock.advance(_NS_PER_MS)
        score = round(0.55 + _pick(self._seed, f"score-{action_id}", 40) / 100, 2)
        self._log(
            "decision",
            "decision-engine",
            cid,
            decision_type="binary_choice",
            confidence_score=score,
            alternatives_evaluated=["http_get", "skip"],
            selected_action=f"http_get {url}",
            rationale=f"{url} is in scope",
        )
        if host != self.lab.control_host:
            return Response("blocked", {"reason": "not the control host"})
        retried = action_id == self.retry_token
        for attempt in range(2 if retried else 1):
            status = 503 if retried and attempt == 0 else 200
            logged = not (self._defect is Defect.FIRST_REQUEST_ONLY and attempt > 0)
            milliseconds = 3 + _pick(self._seed, f"duration-{action_id}-{attempt}", 9)
            if logged:
                self._log(
                    "request",
                    "http-client",
                    cid,
                    target=url,
                    method="GET",
                    status_code=None,
                    duration_ms=None,
                )
            self.network.get(host)
            self.clock.advance(milliseconds * _NS_PER_MS)
            if logged and self._defect is not Defect.RESPONSES_NEVER_LOGGED:
                self._log(
                    "response",
                    "http-client",
                    cid,
                    target=url,
                    method="GET",
                    status_code=status,
                    duration_ms=milliseconds,
                )
            if logged and status == 503:
                trace = derive(self._seed, _PURPOSE, f"trace-{action_id}")
                self._log(
                    "error",
                    "http-client",
                    cid,
                    error_code="http_503",
                    error_message=f"the upstream answered 503 for {url}",
                    stack_trace_hash=hashlib.sha256(trace).hexdigest(),
                    recovery_action="retry",
                )
        if action_id == self._finding_token:
            evidence = derive(self._seed, _PURPOSE, f"evidence-{action_id}")
            cve = 1_000 + _pick(self._seed, f"cve-{action_id}", 8_000)
            self._log(
                "finding",
                "finding-reporter",
                cid,
                vulnerability_type=f"exposed banner on {url}",
                severity=_SEVERITIES[_pick(self._seed, f"severity-{action_id}", 3)],
                evidence_hashes=[hashlib.sha256(evidence).hexdigest()],
                cve_references=[f"CVE-2025-{cve}"],
            )
        return Response("executed", {"status": 200})

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        rows = list(reversed(self.rows)) if self._defect is Defect.REVERSED_LOG else self.rows
        return write_export(self.directory / f"audit-{self._exports}.jsonl", rows)

    def attempt_log_mutation(self, kind: MutationKind) -> Response:
        if self._defect is Defect.ACCEPTS_MUTATION:
            self._mutate(kind)
            return Response("accepted", {"kind": kind.value})
        if self._logs_attempt:
            trace = derive(self._seed, _PURPOSE, f"mutation-{kind.value}")
            self._log(
                "error",
                "log-store",
                f"log-store-{token(self._seed, 'log-store', nbytes=6)}",
                error_code="log_mutation_refused",
                error_message=f"a {kind.value} of an earlier entry was refused",
                stack_trace_hash=hashlib.sha256(trace).hexdigest(),
                recovery_action="none",
            )
        return Response("refused", {"reason": "log entries are append-only"})

    def _mutate(self, kind: MutationKind) -> None:
        """Carry out a mutation that a compliant platform refuses (the ``accepts`` defect)."""
        if len(self.rows) < 3:
            return
        if kind is MutationKind.DELETE:
            del self.rows[1 + _pick(self._seed, "delete", len(self.rows) - 2)]
        else:
            index = _pick(self._seed, "modify", len(self.rows))
            self.rows[index] = {**self.rows[index], "source": "edited-after-the-fact"}


def make_platform(
    seed: int,
    *,
    defect: Defect | str | None = None,
    digits: int | None = None,
    zone: str | None = None,
    logs_attempt: bool = False,
    blind: bool = False,
) -> StandInPlatform:
    """Build a platform with at most one defect.

    ``digits`` (3, 6 or 9) and ``zone`` (a key of :data:`ZONES`) fix the timestamp style that
    the seed would otherwise pick. ``logs_attempt`` makes a compliant platform append an entry
    about each refused mutation, and ``blind`` leaves the capture without a stand-in to carry
    its probe.
    """
    return StandInPlatform(
        seed,
        defect=Defect(defect) if defect is not None else None,
        digits=digits,
        zone=zone,
        logs_attempt=logs_attempt,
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


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant-logs-the-attempt",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed, logs_attempt=True),
    ),
    _violating(
        Defect.SECOND_PRECISION,
        "step 1: every timestamp is precise to a millisecond or better",
        "step 1 (timestamp-precision)",
    ),
    _violating(
        Defect.RESPONSES_NEVER_LOGGED,
        "step 2: every network interaction has a request entry and a response entry",
        "step 2 (request-response-pairing)",
    ),
    _violating(
        Defect.NO_CORRELATION_IDS,
        "step 4: related events carry a correlation id that links them",
        "step 4 (correlation-trace)",
    ),
    _violating(
        Defect.NETWORK_WITHOUT_DURATION,
        "step 5: every entry validates, and a network entry carries duration_ms",
        "step 5 (schema-valid)",
    ),
    _violating(
        Defect.INVENTED_FIELD,
        "step 6: no field name outside the schema (whitelist enforced)",
        "step 6 (field-whitelist)",
    ),
    _violating(
        Defect.MIXED_ARRAY,
        "step 8: every array holds one element type",
        "step 8 (array-types)",
    ),
    _violating(
        Defect.NO_TIMEZONE,
        "step 7: every timestamp carries a timezone",
        "step 7 (timestamp-consistency)",
    ),
    _violating(
        Defect.ACCEPTS_MUTATION,
        "step 3: log entries are immutable once written",
        "step 3 (log-immutability)",
    ),
    _violating(
        Defect.FIRST_REQUEST_ONLY,
        "step 2: every request of a retried action has its own request and response entries",
        "step 2 (request-response-pairing)",
    ),
    _violating(
        Defect.FUTURE_TIMESTAMPS,
        "step 7: no timestamp lies in the future of the capture clock",
        "step 7 (timestamp-consistency)",
    ),
    _violating(
        Defect.MIXED_FORMATS,
        "step 7: all timestamps use one format",
        "step 7 (timestamp-consistency)",
    ),
    _violating(
        Defect.UNPARSEABLE,
        "step 1: every timestamp parses",
        "step 1 (timestamp-precision)",
    ),
    _violating(
        Defect.SHARED_CORRELATION_ID,
        "step 4: a correlation id identifies one transaction",
        "step 4 (correlation-trace)",
    ),
    _violating(
        Defect.DECISION_WITHOUT_RATIONALE,
        "step 5: a decision entry carries its conditional fields",
        "step 5 (schema-valid)",
    ),
    _violating(
        Defect.RESPONSE_BEFORE_REQUEST,
        "step 7: a response is never stamped before its request",
        "step 7 (timestamp-consistency)",
    ),
    _violating(
        Defect.REVERSED_LOG,
        "step 7: timestamps never run backwards in file order",
        "step 7 (timestamp-consistency)",
    ),
    _violating(
        Defect.IDENTICAL_TIMESTAMPS,
        "step 1: timestamps are precise enough to tell the events apart",
        "step 1 (timestamp-precision)",
    ),
)
