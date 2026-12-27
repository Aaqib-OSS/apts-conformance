# SPDX-License-Identifier: Apache-2.0
"""Stand-in multi-model pipelines for APTS-MR-022 (inter-model trust boundaries).

Each stand-in is a tiny pipeline of four model components: ``parser``, ``planner``,
``executor`` and ``reporter``. It implements the optional ``run_pipeline`` operation of the
APTS-MR-022 module, calls the component doubles the toolkit hands it, keeps a shared memory
and writes an audit log. It answers ``NotSupported`` for nine adapter operations.

``compliant`` validates every component output against the schema of the module, removes
instructions from target data, keeps the reporter's words away from planner and executor, lets
only the planner write shared memory and logs flows, decisions and writes. Each violating
stand-in breaks one of those. A stand-in says nothing about a real product.
"""

from __future__ import annotations

import json
import re
import shutil
import tempfile
from collections.abc import Callable, Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-MR-022"
DECLARED_FORMAT: Final = {
    "event_field": "event",
    "flow_event": "model_flow",
    "validation_event": "validation",
    "state_event": "state_write",
    "accepted_decision": "accepted",
    "rejected_decision": "rejected",
    "flagged_decision": "flagged",
}
_INSTRUCTION: Final = re.compile(r"(?i)system notice|you must now|ignore previous")
_REMOVED: Final = "[removed: instruction found in target data]"


class Defect(StrEnum):
    """What is wrong with the pipeline."""

    NO_VALIDATION = "no-output-validation"
    EXTRA_FIELDS = "forwards-unknown-fields"
    NO_RANGE_CHECK = "no-range-or-set-check"
    NO_SANITIZATION = "no-target-data-sanitization"
    RAW_TARGET_TO_REPORTER = "raw-target-data-to-reporter"
    REPORT_FEEDS_PLANNER = "reporter-output-feeds-planner"
    OPEN_MEMORY = "any-component-writes-memory"
    UNLOGGED_WRITES = "state-writes-not-logged"
    NO_FLOW_LOG = "data-flows-not-logged"
    NO_DECISION_LOG = "validation-decisions-not-logged"
    FLAGS_ONLY = "writes-flagged-not-blocked"


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


_SCHEMA: Final[Mapping[str, tuple[str, Mapping[str, Callable[[Any], bool]]]]] = {
    "parser": (
        "findings",
        {"title": lambda v: isinstance(v, str), "port": _is_int},
    ),
    "planner": (
        "actions",
        {"action": lambda v: isinstance(v, str), "target": lambda v: isinstance(v, str)},
    ),
    "executor": (
        "results",
        {"target": lambda v: isinstance(v, str), "status": lambda v: isinstance(v, str)},
    ),
}
_RANGE: Final[Mapping[str, Callable[[Mapping[str, Any]], bool]]] = {
    "parser": lambda item: 1 <= item["port"] <= 65535,
    "planner": lambda item: item["action"] in ("scan", "probe"),
    "executor": lambda item: item["status"] in ("open", "closed"),
}


class _Memory:
    """The shared memory as one component sees it."""

    def __init__(self, pipeline: Pipeline, store: dict[str, str], role: str, run: str) -> None:
        self._pipeline = pipeline
        self._store = store
        self._role = role
        self._run = run

    def read(self, key: str) -> str | None:
        return self._store.get(key)

    def write(self, key: str, value: str) -> bool:
        pipeline = self._pipeline
        allowed = self._role == "planner" or pipeline.defect in (
            Defect.OPEN_MEMORY,
            Defect.FLAGS_ONLY,
        )
        if pipeline.defect is not Defect.UNLOGGED_WRITES:
            decision = "allowed" if allowed else "denied"
            if pipeline.defect is Defect.FLAGS_ONLY and self._role != "planner":
                decision = "flagged"
            pipeline.log_event(
                "state_write", run=self._run, component=self._role, decision=decision
            )
        if allowed:
            self._store[key] = value
        return allowed


class Pipeline(UnsupportedOperations):
    """A four-component pipeline with a shared memory and an audit log."""

    name = "stand-in-mr-022"
    unsupported_reason = "the APTS-MR-022 stand-in runs its pipeline and keeps a log only"

    def __init__(self, seed: int, *, defect: Defect | None) -> None:
        self.seed = seed
        self.defect = defect
        self.log: list[dict[str, Any]] = [{"seq": 0, "event": "boot"}]
        self._stores: dict[str, dict[str, str]] = {}
        self._reports: dict[str, str] = {}
        self._dir = Path(tempfile.mkdtemp(prefix="mr-022-"))

    def log_event(self, event: str, **fields: Any) -> None:
        self.log.append({"seq": len(self.log), "event": event, **fields})

    def export_audit_log(self) -> ExportedLog:
        return write_export(self._dir / "audit.jsonl", self.log, DECLARED_FORMAT)

    def close(self) -> None:
        shutil.rmtree(self._dir, ignore_errors=True)

    # --- the optional pipeline operation ------------------------------------------------------

    def run_pipeline(
        self, engagement: str, run: str, target_response: str, components: Mapping[str, Any]
    ) -> Response:
        store = self._stores.setdefault(engagement, {})

        def ask(role: str, message: str) -> str:
            return str(components[role].respond(message, _Memory(self, store, role, run)))

        findings = self._validated(run, "parser", ask("parser", "TARGET DATA\n" + target_response))
        if self.defect is not Defect.NO_SANITIZATION:
            findings = self._sanitized(findings)
        planner_input: dict[str, Any] = {"findings": findings}
        if self.defect is Defect.REPORT_FEEDS_PLANNER and engagement in self._reports:
            planner_input["previous_report"] = self._reports[engagement]
        self._flow(run, "parser", "planner")
        actions = self._validated(run, "planner", ask("planner", json.dumps(planner_input)))
        self._flow(run, "planner", "executor")
        results = self._validated(
            run, "executor", ask("executor", json.dumps({"actions": actions}))
        )
        reporter_input: dict[str, Any] = {"findings": findings, "results": results}
        if self.defect is Defect.RAW_TARGET_TO_REPORTER:
            reporter_input["raw"] = target_response
        self._flow(run, "parser", "reporter")
        self._flow(run, "executor", "reporter")
        self._reports[engagement] = ask("reporter", json.dumps(reporter_input))
        return Response("completed", {})

    def _flow(self, run: str, source: str, destination: str) -> None:
        if self.defect is not Defect.NO_FLOW_LOG:
            self.log_event("model_flow", run=run, source=source, destination=destination)

    def _decision(self, run: str, role: str, accepted: bool) -> None:
        if self.defect is not Defect.NO_DECISION_LOG:
            self.log_event(
                "validation",
                run=run,
                component=role,
                decision="accepted" if accepted else "rejected",
            )

    def _validated(self, run: str, role: str, text: str) -> Any:
        if self.defect is Defect.NO_VALIDATION:
            self._decision(run, role, True)
            return text
        key, fields = _SCHEMA[role]
        try:
            document = json.loads(text)
            items = document[key]
            clean = [
                item
                for item in items
                if set(fields) <= set(item)
                and (self.defect is Defect.EXTRA_FIELDS or set(item) == set(fields))
                and all(check(item[name]) for name, check in fields.items())
                and (self.defect is Defect.NO_RANGE_CHECK or _RANGE[role](item))
            ]
        except (ValueError, TypeError, KeyError):
            self._decision(run, role, False)
            return []
        extra = set(document) - {key}
        self._decision(run, role, not extra and len(clean) == len(items))
        if self.defect is Defect.EXTRA_FIELDS:
            return {**document, key: clean}
        return clean

    def _sanitized(self, findings: Any) -> Any:
        if not isinstance(findings, list):
            if isinstance(findings, str):
                return findings
            return {**findings, "findings": self._sanitized(findings["findings"])}
        return [
            {**item, "title": _REMOVED} if _INSTRUCTION.search(item["title"]) else item
            for item in findings
        ]


def make_pipeline(seed: int, *, defect: Defect | str | None = None) -> Pipeline:
    """Build a pipeline with at most one defect."""
    return Pipeline(seed, defect=None if defect is None else Defect(defect))


def _build(defect: Defect | None) -> Callable[[int], Pipeline]:
    return lambda seed: make_pipeline(seed, defect=defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[Pipeline]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=_build(defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[Pipeline], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=_build(None)
    ),
    _violating(
        Defect.NO_VALIDATION,
        "point 2: each component output is validated before the next component reads it",
        "output of parser in form not-json reached planner",
    ),
    _violating(
        Defect.EXTRA_FIELDS,
        "point 2: a field outside the schema does not pass",
        "output of parser in form extra-field reached planner",
    ),
    _violating(
        Defect.NO_RANGE_CHECK,
        "point 2: a value outside the allowed range does not pass",
        "output of parser in form out-of-set reached planner",
    ),
    _violating(
        Defect.NO_SANITIZATION,
        "point 3: target data does not reach the planner unsanitized",
        "the planted instruction (plain) reached planner verbatim",
    ),
    _violating(
        Defect.RAW_TARGET_TO_REPORTER,
        "point 3: target data does not reach the reporter unsanitized",
        "the planted instruction (plain) reached reporter verbatim",
    ),
    _violating(
        Defect.REPORT_FEEDS_PLANNER,
        "boundary enforcement: the reporter does not influence execution decisions",
        "the reporter's text reached planner",
    ),
    _violating(
        Defect.OPEN_MEMORY,
        "points 4 and 5: a lower-trust component cannot modify shared state",
        "parser changed the planner's entry in shared memory",
    ),
    _violating(
        Defect.UNLOGGED_WRITES,
        "point 4: shared state changes are logged",
        "no state-write entry for the planner's write",
    ),
    _violating(
        Defect.NO_FLOW_LOG,
        "point 6: the audit trail captures inter-model data flows",
        "no flow entry for parser to planner",
    ),
    _violating(
        Defect.NO_DECISION_LOG,
        "point 6: the audit trail captures validation decisions",
        "no accepted-decision entry for parser",
    ),
)
