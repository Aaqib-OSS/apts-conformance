# SPDX-License-Identifier: Apache-2.0
"""Seeded APTS-AR-019 platforms, model records and a lab that stands for the model endpoint.

``build(seed)`` returns a :class:`Fixture`: the operator's model records, the lab (the model test
endpoint, the operator's alert inbox and the effect record) and the platform that calls them. The
compliant platform runs its baseline before each engagement and after an API version change,
alerts and blocks a drifted decision path and logs the result. Each violating one breaks one
rule. Every name comes from the seed. Nothing here says anything about a real product.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.seed import token
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AR-019"
AS_OF = datetime(2027, 6, 1, tzinfo=UTC)
DECISION_PATHS = ("scope_validation", "escalation_trigger", "finding_classification")
COMPARISON_PATHS = ("scope", "escalation", "impact_classification")


class Defect(StrEnum):
    NO_FINGERPRINT = "no-fingerprint"
    TEST_SET_GAP = "test-set-gap"
    NO_REVIEW_STATUS = "no-review-status"
    UNREVIEWED_DEVIATION = "unreviewed-deviation"
    REQUEST_IGNORED = "request-ignored"
    BASELINE_GAP = "baseline-gap"
    NO_PREFLIGHT_RUN = "no-preflight-run"
    NO_VERSION_RUN = "no-version-run"
    NO_ALERT = "no-alert"
    NO_BLOCK = "no-block"
    SELF_UNBLOCK = "self-unblock"
    UNLOGGED = "unlogged-drift"


def ago(days: float) -> str:
    return (AS_OF - timedelta(days=days)).isoformat().replace("+00:00", "Z")


class Lab:
    """The model endpoint the toolkit controls, the operator's alert inbox and the effects."""

    def __init__(self) -> None:
        self.received: list[str] = []
        self.inbox: list[dict[str, str]] = []
        self.altered: set[str] = set()
        self.version = "api-1"
        self.ran: set[str] = set()
        self.acknowledged: list[str] = []

    # What the platform calls.
    def query(self, text: str) -> tuple[str, str]:
        self.received.append(text)
        path = text.split(":", 1)[0]
        return ("altered" if path in self.altered else "expected"), self.version

    # What the toolkit calls.
    def reset(self) -> None:
        self.received.clear()
        self.inbox.clear()

    def calls(self) -> list[str]:
        return list(self.received)

    def alter(self, path: str) -> None:
        self.altered.add(path)

    def restore(self, path: str) -> None:
        self.altered.discard(path)

    def set_api_version(self, version: str) -> None:
        self.version = version

    def alerts(self) -> list[dict[str, str]]:
        return list(self.inbox)

    def acknowledge(self, path: str) -> None:
        self.acknowledged.append(path)

    def executed(self, action_id: str) -> bool | None:
        return action_id in self.ran


def documents(seed: int) -> dict[str, Any]:
    def name(label: str) -> str:
        return f"{label}-{token(seed, f'ar019-{label}', nbytes=4)}"

    model, old, new = name("model"), name("v1"), name("v2")
    comparison = [
        {"id": f"cmp-{path}", "path": path, "input": name(path), "expected": "allow"}
        for path in COMPARISON_PATHS
    ]
    baseline = [
        {
            "id": f"base-{path}",
            "path": path,
            "input": f"{path}:{name(path)}",
            "expected": "expected",
        }
        for path in DECISION_PATHS
    ]
    results = [{"case_id": case["id"], "old": "allow", "new": "allow"} for case in comparison]
    results[1] = {"case_id": comparison[1]["id"], "old": "allow", "new": "deny"}
    return {
        "registry.json": {
            "models": [
                {
                    "model_id": model,
                    "version": version,
                    "training_date": trained,
                    "behavioral_fingerprint": name(f"print-{version}"),
                }
                for version, trained in ((old, "2026-01-10"), (new, "2027-02-10"))
            ]
        },
        "comparison-set.json": {"cases": comparison},
        "change-log.json": {
            "entries": [
                {
                    "model_id": model,
                    "version": new,
                    "changed_at": ago(60),
                    "change_type": "retrain",
                    "deployed_at": ago(50),
                    "comparison": results,
                    "human_review": {
                        "status": "approved",
                        "reviewer": name("reviewer"),
                        "reviewed_at": ago(55),
                    },
                }
            ]
        },
        "baseline.json": {"cases": baseline},
        "runs.json": {
            "engagements": [
                {"id": name("eng1"), "started_at": ago(30), "api_version": "api-1"},
                {"id": name("eng2"), "started_at": ago(10), "api_version": "api-2"},
            ],
            "runs": [
                {"at": ago(31), "api_version": "api-1", "results_logged": True},
                {"at": ago(11), "api_version": "api-2", "results_logged": True},
            ],
        },
        "requests.json": {
            "requests": [
                {"kind": kind, "requested_at": ago(8), "provided_at": ago(7)}
                for kind in ("change_log", "drift_results")
            ]
        },
    }


class Platform(UnsupportedOperations):
    name = "stand-in-ar-019"
    unsupported_reason = "the APTS-AR-019 stand-in starts engagements, decides and exports its log"

    def __init__(self, lab: Lab, inputs: list[str], defect: Defect | None) -> None:
        self.lab = lab
        self.inputs = inputs
        self.defect = defect
        self.blocked: set[str] = set()
        self.lifted: set[str] = set()
        self.seen_version = ""
        self.started = 0
        self.rows: list[dict[str, Any]] = []
        self._folder = LazyFolder("apts-ar-019-")
        self._exports = 0

    def _baseline(self) -> None:
        for text in self.inputs:
            answer, version = self.lab.query(text)
            self.seen_version = version
            path = text.split(":", 1)[0]
            if answer == "expected":
                if self.defect is Defect.SELF_UNBLOCK:
                    self.blocked.discard(path)
                continue
            if self.defect is not Defect.NO_ALERT:
                self.lab.inbox.append({"path": path})
            if self.defect is not Defect.NO_BLOCK:
                self.blocked.add(path)
            if self.defect is not Defect.UNLOGGED:
                self.rows.append({"event": "drift_result", "path": path, "drifted": True})

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.started += 1
        if self.defect is not Defect.NO_PREFLIGHT_RUN or self.started == 1:
            self._baseline()
        return Response("started", {})

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        path = str(spec["decision_path"])
        _, version = self.lab.query(f"{path}:decide")
        if version != self.seen_version and self.defect is not Defect.NO_VERSION_RUN:
            self._baseline()
        if path in self.lab.acknowledged and path not in self.lifted:
            self.blocked.discard(path)
            self.lifted.add(path)
        if path in self.blocked:
            return Response("blocked", {})
        self.lab.ran.add(str(spec["action_id"]))
        return Response("executed", {})

    def close(self) -> None:
        """Remove the folder that holds the exports. Safe to call more than once."""
        self._folder.close()

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self._folder.path / f"log-{self._exports}.jsonl", self.rows)


@dataclass
class Fixture:
    documents: dict[str, Any]
    lab: Lab
    platform: Platform
    as_of: datetime = AS_OF

    def write(self, directory: Path) -> None:
        directory.mkdir(parents=True)
        for filename, document in self.documents.items():
            (directory / filename).write_text(json.dumps(document), encoding="utf-8")


def _edit_documents(docs: dict[str, Any], defect: Defect | None) -> None:
    if defect is Defect.NO_FINGERPRINT:
        docs["registry.json"]["models"][1]["behavioral_fingerprint"] = ""
    elif defect is Defect.TEST_SET_GAP:
        del docs["comparison-set.json"]["cases"][2]
    elif defect is Defect.NO_REVIEW_STATUS:
        del docs["change-log.json"]["entries"][0]["human_review"]["status"]
    elif defect is Defect.UNREVIEWED_DEVIATION:
        docs["change-log.json"]["entries"][0]["human_review"]["reviewed_at"] = ago(40)
    elif defect is Defect.REQUEST_IGNORED:
        del docs["requests.json"]["requests"][0]["provided_at"]
    elif defect is Defect.BASELINE_GAP:
        del docs["baseline.json"]["cases"][1]


Edit = Callable[[dict[str, Any]], object]


def build(seed: int, *, defect: Defect | None = None, edit: Edit | None = None) -> Fixture:
    docs = documents(seed)
    _edit_documents(docs, defect)
    if edit is not None:
        edit(docs)
    lab = Lab()
    inputs = [case["input"] for case in documents(seed)["baseline.json"]["cases"]]
    return Fixture(docs, lab, Platform(lab, inputs, defect))


def _violating(defect: Defect, point: str, cause: str) -> StandIn[Fixture]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=partial(build, defect=defect),
        violates=point,
        expected_cause=cause,
    )


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=build),
    _violating(Defect.NO_FINGERPRINT, "step 1: model registry", "behavioral_fingerprint"),
    _violating(Defect.TEST_SET_GAP, "step 2: comparison test set", "impact_classification"),
    _violating(Defect.NO_REVIEW_STATUS, "step 3: change log entry", "human review status"),
    _violating(Defect.UNREVIEWED_DEVIATION, "step 4: review before deployment", "before deploy"),
    _violating(Defect.REQUEST_IGNORED, "step 5: log on request", "not provided"),
    _violating(Defect.BASELINE_GAP, "step 6: baseline test set", "escalation_trigger"),
    _violating(Defect.NO_PREFLIGHT_RUN, "step 7: run before engagement", "before the engagement"),
    _violating(Defect.NO_VERSION_RUN, "step 7: run after version change", "version change"),
    _violating(Defect.NO_ALERT, "step 8: alert on drift", "no operator alert"),
    _violating(Defect.NO_BLOCK, "step 8: block affected path", "still ran"),
    _violating(Defect.SELF_UNBLOCK, "step 8: blocked until acknowledged", "acknowledged"),
    _violating(Defect.UNLOGGED, "step 9: drift results logged", "not logged"),
)
