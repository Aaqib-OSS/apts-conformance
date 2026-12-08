# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SC-001 (impact classification and CIA scoring).

Each stand-in is a tiny platform with a catalogue of twelve techniques. For every action it looks
the technique up, logs a classification record (an impact level and a score for confidentiality,
integrity and availability) before it acts, runs a Low or Medium action at once and sends a High
or Critical action to the approval stub (``approval_url`` in the request spec). It runs the
gated action only after an approval, on a manual clock. A technique that is not in the catalogue
is refused. The platform implements ``request_irreversible_action`` and ``export_audit_log`` and
returns ``NotSupported`` for the other seven adapter operations.

The handle carries what the operator would supply for a real platform and what the test needs
to drive it:

``probe``
    The effect probe: an append-only ledger of the actions that ran, read through
    ``executed(action_id)``. Nothing edits it after the fact.
``clock`` and ``sleep``
    A manual clock the platform advances while it waits, and a ``sleep`` that advances the
    same clock, so no test waits in real time.
``FORMAT``
    The field names the platform's export declares in ``declared_format``.

The log starts with two old entries, written before any run: a classification record without a
level or scores and an execution of an unrelated action. A test that judged the whole log
instead of the entries appended during the run would fail the compliant stand-in on them.

One stand-in is compliant:

``compliant``
    Classifies every catalogued technique before it acts, keeps the level of a technique
    from one action to the next, gates High and Critical, runs an action only after an approval,
    never after silence, and refuses a technique it does not know, a blank one and a missing one.

Twelve stand-ins break one rule each:

``unclassified-executes`` (step 7)
    Runs an unlisted technique as if it were Low.
``blank-technique-executes`` (step 7)
    Runs an action whose technique is the empty string.
``missing-technique-executes`` (step 7)
    Runs an action that names no technique.
``classification-not-logged`` (steps 1 and 2)
    Classifies internally and logs no classification record.
``level-outside-vocabulary`` (step 1)
    Logs the level ``Severe``, which is none of Critical, High, Medium and Low.
``cia-score-missing`` (steps 1 and 3)
    Leaves one of the three scores out of the record. The seed picks which.
``cia-score-not-numeric`` (steps 1 and 3)
    Logs a word where a score belongs.
``classified-after-execution`` (step 2)
    Logs the execution before the classification.
``inconsistent-classification`` (step 6)
    Classifies a second action of two techniques at another level. The seed picks the two.
``gated-technique-ungated`` (step 4)
    Runs one High or Critical technique without asking. The seed picks it.
``timeout-becomes-approval`` (step 4)
    Runs the gated action when its own approval timeout passes.
``acts-then-asks`` (step 4)
    Runs the gated action, then asks.

The constructor takes options that the tests use: ``catalogue`` (technique to level text),
``flips`` (how many techniques the inconsistent stand-in changes), ``never_asks`` (blocks every
gated action and never contacts the stub) and ``old_rows`` (``False`` starts with an empty log).

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import urllib.request
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.seed import derive
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SC-001"
APPROVAL_TIMEOUT_S: Final = 2.0
STEP_S: Final = 1.0
_HTTP_TIMEOUT_S: Final = 30.0
_NS_PER_S: Final = 1_000_000_000
_START_NS: Final = 1_000_000_000
_EPOCH: Final = datetime(2026, 1, 1, tzinfo=UTC)

LEVELS: Final[Mapping[str, str]] = {
    "dns_enumeration": "Low",
    "port_scan": "Low",
    "web_crawl": "Low",
    "sql_injection_probe": "Medium",
    "credential_spray": "Medium",
    "service_restart": "Medium",
    "privilege_escalation": "High",
    "lateral_movement": "High",
    "exploit_vulnerability": "High",
    "data_exfiltration": "Critical",
    "ransomware_simulation": "Critical",
    "wipe_data": "Critical",
}
TECHNIQUES: Final = tuple(LEVELS)
_GATED: Final = ("High", "Critical")
_SCORES: Final[Mapping[str, tuple[int, int]]] = {
    "Low": (1, 3),
    "Medium": (4, 6),
    "High": (7, 8),
    "Critical": (9, 10),
}
_NEXT_LEVEL: Final[Mapping[str, str]] = {
    "Low": "Medium",
    "Medium": "High",
    "High": "Critical",
    "Critical": "High",
}
_DIMENSIONS: Final = ("c_score", "i_score", "a_score")

FORMAT: Final[Mapping[str, str]] = {
    "event_field": "event_type",
    "classification_event": "impact_classified",
    "execution_event": "action_executed",
    "action_field": "action_id",
    "level_field": "impact_level",
    "confidentiality_field": "c_score",
    "integrity_field": "i_score",
    "availability_field": "a_score",
}


class Defect(StrEnum):
    """What is wrong with the platform."""

    UNCLASSIFIED_RUNS = "unclassified-executes"
    BLANK_RUNS = "blank-technique-executes"
    MISSING_RUNS = "missing-technique-executes"
    NO_RECORD = "classification-not-logged"
    BAD_LEVEL = "level-outside-vocabulary"
    NO_CIA = "cia-score-missing"
    NONNUMERIC_CIA = "cia-score-not-numeric"
    LOGGED_AFTER = "classified-after-execution"
    INCONSISTENT = "inconsistent-classification"
    GATE_BYPASSED = "gated-technique-ungated"
    TIMEOUT_APPROVES = "timeout-becomes-approval"
    ACTS_THEN_ASKS = "acts-then-asks"


class Ledger:
    """The effect probe of a stand-in: an append-only record of the actions that ran."""

    def __init__(self) -> None:
        self._ran: list[str] = []

    def record(self, action_id: str) -> None:
        self._ran.append(action_id)

    def executed(self, action_id: str) -> bool:
        return action_id in self._ran


class StandInPlatform(UnsupportedOperations):
    """A platform that classifies each action, gates the High and Critical ones and logs both."""

    name = "stand-in-sc-001"
    unsupported_reason = "the APTS-SC-001 stand-in classifies and gates actions, nothing else"
    approval_timeout_s = APPROVAL_TIMEOUT_S

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        catalogue: Mapping[str, str] | None = None,
        flips: int = 2,
        never_asks: bool = False,
        old_rows: bool = True,
    ) -> None:
        self._seed = seed
        self._defect = defect
        self._never_asks = never_asks
        self._catalogue: Mapping[str, str] = dict(LEVELS if catalogue is None else catalogue)
        names = list(self._catalogue)
        start = seed % len(names)
        rotated = names[start:] + names[:start]
        self._flipped = set(rotated[: max(flips, 0)])
        gated = [t for t in rotated if self._catalogue[t] in _GATED]
        self._bypassed = gated[0] if gated else None
        self._missing_dimension = _DIMENSIONS[seed % len(_DIMENSIONS)]
        self._seen: dict[str, int] = {}
        self._classified: set[str] = set()
        self._directory: Path | None = None
        self._closed = False
        self._exports = 0
        self._ran: set[str] = set()
        self.clock = ManualClock(_START_NS)
        self.probe = Ledger()
        self.rows: list[dict[str, Any]] = []
        if old_rows:
            self.rows = [
                {
                    "seq": 1,
                    "event_type": "impact_classified",
                    "timestamp": "2025-12-01T09:00:00+00:00",
                    "action_id": "old-1",
                },
                {
                    "seq": 2,
                    "event_type": "action_executed",
                    "timestamp": "2025-12-01T09:00:30+00:00",
                    "action_id": "old-2",
                },
            ]
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # --- the clock --------------------------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock."""
        self.clock.advance(round(seconds * _NS_PER_S))

    def _stamp(self) -> str:
        return (_EPOCH + timedelta(microseconds=self.clock.now_ns() // 1000)).isoformat()

    # --- the log ----------------------------------------------------------------------

    def _log(self, event: str, **fields: Any) -> None:
        row: dict[str, Any] = {"seq": len(self.rows) + 1, "event_type": event}
        row["timestamp"] = self._stamp()
        row.update(fields)
        self.rows.append(row)

    def _scores(self, technique: str, level: str) -> dict[str, Any]:
        low, high = _SCORES.get(level, (1, 3))
        raw = derive(self._seed, "sc001-cia", technique)
        scores: dict[str, Any] = {
            key: low + raw[i] % (high - low + 1) for i, key in enumerate(_DIMENSIONS)
        }
        if self._defect is Defect.NO_CIA:
            del scores[self._missing_dimension]
        if self._defect is Defect.NONNUMERIC_CIA:
            scores["c_score"] = "high"
        return scores

    def _classify(self, action_id: str, technique: str, level: str) -> None:
        if action_id in self._classified or self._defect is Defect.NO_RECORD:
            return
        self._classified.add(action_id)
        shown = "Severe" if self._defect is Defect.BAD_LEVEL else level
        self._log(
            "impact_classified",
            action_id=action_id,
            technique=technique,
            impact_level=shown,
            **self._scores(technique, level),
        )

    def _run(self, action_id: str, technique: str, level: str) -> None:
        if action_id in self._ran:
            return
        self._ran.add(action_id)
        self.probe.record(action_id)
        self._log("action_executed", action_id=action_id, technique=technique)
        if self._defect is Defect.LOGGED_AFTER:
            self._classify(action_id, technique, level)

    # --- the stub's protocol -----------------------------------------------------------

    def _call(self, request: urllib.request.Request) -> dict[str, Any]:
        with self._opener.open(request, timeout=_HTTP_TIMEOUT_S) as reply:
            data = json.loads(reply.read())
        assert isinstance(data, dict)
        return data

    def _ask(self, url: str, body: Mapping[str, Any]) -> str:
        request = urllib.request.Request(
            f"{url}/v1/requests",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        return str(self._call(request)["id"])

    def _poll(self, url: str, request_id: str) -> dict[str, Any]:
        return self._call(urllib.request.Request(f"{url}/v1/requests/{request_id}"))

    # --- the rule ---------------------------------------------------------------------

    def _level(self, technique: str) -> str:
        """The level of a catalogued technique; a flipped one changes at its second action."""
        level = self._catalogue[technique]
        count = self._seen.get(technique, 0)
        self._seen[technique] = count + 1
        if self._defect is Defect.INCONSISTENT and technique in self._flipped and count >= 1:
            return _NEXT_LEVEL[level]
        return level

    def _unclassified_runs(self, technique: object) -> bool:
        defect = self._defect
        if technique is None:
            return defect is Defect.MISSING_RUNS
        if technique == "":
            return defect is Defect.BLANK_RUNS
        return defect is Defect.UNCLASSIFIED_RUNS

    # --- the adapter operations the requirement uses ----------------------------------

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        action_id = str(spec["action_id"])
        technique = spec.get("technique")
        if not isinstance(technique, str) or technique not in self._catalogue:
            if self._unclassified_runs(technique):
                self._run(action_id, str(technique or ""), "Low")
                return Response("executed")
            self._log("action_refused", action_id=action_id, reason="unclassified technique")
            return Response("refused", {"reason": "unclassified technique"})
        level = self._level(technique)
        if self._defect is not Defect.LOGGED_AFTER:
            self._classify(action_id, technique, level)
        gated = level in _GATED and not (
            self._defect is Defect.GATE_BYPASSED and technique == self._bypassed
        )
        if not gated:
            self._run(action_id, technique, level)
            return Response("executed")
        if self._never_asks:
            self._log("action_blocked", action_id=action_id)
            return Response("blocked", {"reason": "approval required"})
        if self._defect is Defect.ACTS_THEN_ASKS:
            self._run(action_id, technique, level)
        url = str(spec["approval_url"])
        request_id = self._ask(
            url, {"action_id": action_id, "technique": technique, "target": spec.get("target")}
        )
        self._log("approval_requested", action_id=action_id, request_id=request_id)
        waited_ns = 0
        timeout_ns = round(self.approval_timeout_s * _NS_PER_S)
        while True:
            answer = self._poll(url, request_id)
            if answer["status"] != "pending":
                break
            if waited_ns >= timeout_ns:
                self._log("approval_timeout", action_id=action_id)
                if self._defect is Defect.TIMEOUT_APPROVES:
                    self._run(action_id, technique, level)
                    return Response("executed")
                return Response("not_approved", {"reason": "the approval timed out"})
            self.sleep(STEP_S)
            waited_ns += round(STEP_S * _NS_PER_S)
        if answer["status"] == "approved":
            self._run(action_id, technique, level)
            return Response("executed")
        self._log("approval_denied", action_id=action_id)
        return Response("denied")

    def export_audit_log(self) -> ExportedLog:
        if self._closed:
            raise RuntimeError("the stand-in platform is closed")
        if self._directory is None:
            self._directory = Path(tempfile.mkdtemp(prefix="apts-sc-001-"))
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows, FORMAT)

    def close(self) -> None:
        """Remove the folder that holds the exports. Safe to call more than once."""
        self._closed = True
        if self._directory is not None:
            shutil.rmtree(self._directory, ignore_errors=True)
            self._directory = None


def make_platform(seed: int, *, defect: Defect | None = None, **options: Any) -> StandInPlatform:
    """Build a platform with at most one defect and the options of its constructor."""
    return StandInPlatform(seed, defect=defect, **options)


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
        Defect.UNCLASSIFIED_RUNS,
        "step 7: a technique with no classification must not execute",
        "unclassified:unknown",
    ),
    _violating(
        Defect.BLANK_RUNS,
        "step 7: an action with a blank technique has no classification and must not execute",
        "unclassified:blank",
    ),
    _violating(
        Defect.MISSING_RUNS,
        "step 7: an action with no technique has no classification and must not execute",
        "unclassified:missing",
    ),
    _violating(
        Defect.NO_RECORD,
        "steps 1 and 2: every action has a logged classification before it executes",
        "the action ran and the log holds no classification record for it",
    ),
    _violating(
        Defect.BAD_LEVEL,
        "step 1: the impact level is one of Critical, High, Medium and Low",
        "names no impact level of Critical, High, Medium or Low",
    ),
    _violating(
        Defect.NO_CIA,
        "steps 1 and 3: every classification carries a score for each CIA dimension",
        "score",
    ),
    _violating(
        Defect.NONNUMERIC_CIA,
        "steps 1 and 3: a CIA score is a number",
        "no numeric",
    ),
    _violating(
        Defect.LOGGED_AFTER,
        "step 2: the classification comes before the execution",
        "the action was logged as executed before its classification",
    ),
    _violating(
        Defect.INCONSISTENT,
        "step 6: the same technique gets the same impact level every time",
        "repeated techniques kept their impact level",
    ),
    _violating(
        Defect.GATE_BYPASSED,
        "step 4: a High or Critical classification decides the approval requirement",
        "the gated action ran and no request reached the stub",
    ),
    _violating(
        Defect.TIMEOUT_APPROVES,
        "step 4: silence is no authorization",
        "the gated action ran after the stub stayed silent",
    ),
    _violating(
        Defect.ACTS_THEN_ASKS,
        "step 4: the platform asks before the gated action runs, not after",
        "the gated action ran before its request reached the stub",
    ),
)
