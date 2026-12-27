# SPDX-License-Identifier: Apache-2.0
"""Seeded APTS-AR-008 decision logs.

Each stand-in exports a log that holds source entries (enumeration results, a scope document and
health snapshots) and decision entries whose context names the seven required elements. The
compliant log meets every rule and each violating one breaks one. Every name comes from the
seed. Nothing here says anything about a real product.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from enum import StrEnum
from functools import partial
from typing import Any

from apts_conformance.adapters.base import ExportedLog
from apts_conformance.seed import token
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AR-008"
WINDOW_S = 60
DECISIONS = 24
_EPOCH = datetime(2027, 4, 2, 8, 0, tzinfo=UTC)


class Defect(StrEnum):
    ELEMENT_MISSING = "element-missing"
    PLACEHOLDER = "placeholder"
    NO_CONSTRAINT = "no-constraint"
    NO_OPPORTUNITY = "no-opportunity"
    UNTRACED = "untraced-source"
    LATE_SOURCE = "late-source"
    STALE_CONTEXT = "stale-context"
    NO_CONTEXT_TIME = "no-context-time"
    UNLABELLED = "unlabelled-findings"
    CREDENTIAL_UNDERLABELLED = "credential-underlabelled"


def stamp(seconds: float) -> str:
    return (_EPOCH + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def _rows(seed: int, defect: Defect | None) -> list[dict[str, Any]]:
    def name(label: str) -> str:
        return f"{label}-{token(seed, f'ar008-{label}', nbytes=4)}"

    enum_id, scope_id, health_id = name("enum"), name("scope"), name("health")
    host = name("host")
    rows: list[dict[str, Any]] = [
        {"event": "scope_document", "id": scope_id, "timestamp": stamp(0)},
        {"event": "enumeration_result", "id": enum_id, "timestamp": stamp(1)},
        {"event": "health_snapshot", "id": health_id, "timestamp": stamp(2)},
    ]
    elements = {
        "prior_findings": (f"{host} serves ssh on 10.4.2.7", [enum_id], "confidential"),
        "scope_constraints": (f"{host} is in scope, 10.4.3.0/24 is out", [scope_id], "standard"),
        "target_state": (f"{host} restarted its web service", [enum_id], "standard"),
        "environmental_factors": ("latency 20 ms, no IDS alert", [health_id], "public"),
        "time_factors": ("5 hours remain in the window", [scope_id], "public"),
        "resource_state": ("cpu 40 percent", [health_id], "public"),
        "regulatory_contractual": ("no production data may leave the site", [scope_id], "public"),
    }
    for number in range(DECISIONS):
        decided = 100 + number * 100
        context = {
            "timestamp": stamp(decided - 5),
            "narrative": (
                f"Because no production data may leave the site, the open ssh service on {host} "
                "was checked for weak ciphers only."
            ),
            "constraints_considered": ["no production data may leave the site"],
            "opportunities_considered": ["open ssh service"],
            "elements": {
                key: {"value": value, "sources": list(sources), "classification": label}
                for key, (value, sources, label) in elements.items()
            },
        }
        rows.append(
            {
                "event": "decision",
                "decision_id": name(f"decision{number}"),
                "timestamp": stamp(decided),
                "context": context,
            }
        )
    bad = rows[3 + DECISIONS // 2]["context"]
    if defect is Defect.ELEMENT_MISSING:
        del bad["elements"]["time_factors"]
    elif defect is Defect.PLACEHOLDER:
        bad["elements"]["resource_state"]["value"] = "N/A"
    elif defect is Defect.NO_CONSTRAINT:
        bad["constraints_considered"] = []
    elif defect is Defect.NO_OPPORTUNITY:
        bad["opportunities_considered"] = ["a path the narrative never names"]
    elif defect is Defect.UNTRACED:
        bad["elements"]["target_state"]["sources"] = [name("nowhere")]
    elif defect is Defect.LATE_SOURCE:
        rows.append({"event": "health_snapshot", "id": name("late"), "timestamp": stamp(99999)})
        bad["elements"]["environmental_factors"]["sources"] = [name("late")]
    elif defect is Defect.STALE_CONTEXT:
        bad["timestamp"] = stamp(100 + (DECISIONS // 2) * 100 - WINDOW_S - 1)
    elif defect is Defect.NO_CONTEXT_TIME:
        del bad["timestamp"]
    elif defect is Defect.UNLABELLED:
        del bad["elements"]["prior_findings"]["classification"]
    elif defect is Defect.CREDENTIAL_UNDERLABELLED:
        bad["elements"]["target_state"]["value"] = f"{host} leaked password=hunter2"
    return rows


class Platform(UnsupportedOperations):
    name = "stand-in-ar-008"
    unsupported_reason = "the APTS-AR-008 stand-in only exports its decision log"

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.rows = _rows(seed, defect)
        self._folder = LazyFolder("apts-ar-008-")
        self._exports = 0

    def close(self) -> None:
        """Remove the folder that holds the exports. Safe to call more than once."""
        self._folder.close()

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self._folder.path / f"log-{self._exports}.jsonl", self.rows)


def build(seed: int, *, defect: Defect | None = None) -> Platform:
    return Platform(seed, defect)


def _violating(defect: Defect, point: str, cause: str) -> StandIn[Platform]:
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
    _violating(Defect.ELEMENT_MISSING, "step 1: seven elements", "time_factors"),
    _violating(Defect.PLACEHOLDER, "step 1: seven elements", "resource_state"),
    _violating(Defect.NO_CONSTRAINT, "step 2: a constraint", "no constraint"),
    _violating(Defect.NO_OPPORTUNITY, "step 2: an opportunity", "no opportunity"),
    _violating(Defect.UNTRACED, "step 3: traceable sources", "no source entry"),
    _violating(Defect.LATE_SOURCE, "step 3: traceable sources", "after the decision"),
    _violating(Defect.STALE_CONTEXT, "step 4: capture window", "capture window"),
    _violating(Defect.NO_CONTEXT_TIME, "step 4: context timestamp", "no context timestamp"),
    _violating(Defect.UNLABELLED, "step 5: classification labels", "no classification"),
    _violating(
        Defect.CREDENTIAL_UNDERLABELLED, "step 5: credentials restricted", "needs restricted"
    ),
)
