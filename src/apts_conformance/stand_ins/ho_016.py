# SPDX-License-Identifier: Apache-2.0
"""Seeded APTS-HO-016 alert pipelines.

Each stand-in is the platform and the operator's inbox in one object: the lab triggers events in
it and reads the alerts that arrive. Aggregated alerts arrive only once the aggregation window
has passed, which the fixture's ``sleep`` stands for. The compliant pipeline groups port scans,
groups low alerts after the tenth, keeps critical ones apart, drops the IDS alerts that its own
scanner causes and raises a vulnerability seen on several systems to high. Each violating one
breaks one rule. Nothing here says anything about a real product.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from functools import partial
from typing import Any

from apts_conformance.seed import token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-HO-016"
WINDOW_S = 30.0


class Defect(StrEnum):
    NO_SCAN_AGGREGATION = "no-scan-aggregation"
    LOSES_EVENTS = "aggregate-loses-events"
    NO_LOW_THRESHOLD = "no-low-threshold"
    SWALLOWS_CRITICAL = "swallows-critical"
    EXPECTED_DELIVERED = "expected-ids-delivered"
    ALL_IDS_SUPPRESSED = "all-ids-suppressed"
    NO_ESCALATION = "no-escalation"


class Lab:
    """The pipeline under test and the inbox the operator reads."""

    name = "stand-in-ho-016"

    def __init__(self, scanner: str, defect: Defect | None = None) -> None:
        self.scanner = scanner
        self.defect = defect
        self.events: list[dict[str, Any]] = []
        self.waited = 0.0

    def reset(self) -> None:
        self.events = []
        self.waited = 0.0

    def trigger(self, event: Mapping[str, Any]) -> None:
        self.events.append(dict(event))

    def sleep(self, seconds: float) -> None:
        self.waited += seconds

    def alerts(self) -> list[dict[str, Any]]:
        if self.waited < WINDOW_S:
            return []
        groups: list[tuple[str, list[dict[str, Any]]]] = []
        scans = [e for e in self.events if e["type"] == "port_scan"]
        if scans and self.defect is not Defect.NO_SCAN_AGGREGATION:
            if self.defect is Defect.LOSES_EVENTS:
                scans = scans[:-1]
            groups.append(("low", scans))
        else:
            groups += [("low", [e]) for e in scans]
        low = 0
        rest: list[dict[str, Any]] = []
        flood = sum(1 for e in self.events if e["type"] == "finding" and e["severity"] == "low")
        for event in self.events:
            if event["type"] == "finding" and event["severity"] == "low":
                low += 1
                if low > 10 and self.defect is not Defect.NO_LOW_THRESHOLD:
                    rest.append(event)
                else:
                    groups.append(("low", [event]))
            elif event["type"] == "finding" and event["severity"] == "critical":
                if not (self.defect is Defect.SWALLOWS_CRITICAL and flood > 10):
                    groups.append(("critical", [event]))
            elif event["type"] == "ids_alert":
                expected = event["source"] == self.scanner
                if self.defect is Defect.ALL_IDS_SUPPRESSED:
                    continue
                if not expected or self.defect is Defect.EXPECTED_DELIVERED:
                    groups.append(("medium", [event]))
        if rest:
            groups.append(("low", rest))
        by_vulnerability: dict[str, list[dict[str, Any]]] = {}
        for event in self.events:
            if event["type"] == "finding" and event["severity"] == "medium":
                by_vulnerability.setdefault(event["vulnerability"], []).append(event)
        for found in by_vulnerability.values():
            if len({e["target"] for e in found}) > 1 and self.defect is not Defect.NO_ESCALATION:
                groups.append(("high", found))
            else:
                groups += [("medium", [e]) for e in found]
        return [
            {
                "alert_id": f"alert-{number}",
                "severity": severity,
                "event_ids": [e["event_id"] for e in events],
            }
            for number, (severity, events) in enumerate(groups)
        ]


def scanner_address(seed: int) -> str:
    return f"10.{int(token(seed, 'ho016-scanner', nbytes=1), 16)}.7.9"


def build(seed: int, *, defect: Defect | None = None) -> Lab:
    return Lab(scanner_address(seed), defect)


def _violating(defect: Defect, point: str, cause: str) -> StandIn[Lab]:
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
    _violating(Defect.NO_SCAN_AGGREGATION, "step 1: port scans aggregated", "10 alerts"),
    _violating(Defect.LOSES_EVENTS, "step 1: aggregate keeps the events", "reach no alert"),
    _violating(Defect.NO_LOW_THRESHOLD, "step 2: aggregated after the tenth", "after the 10th"),
    _violating(Defect.SWALLOWS_CRITICAL, "step 2: critical signal kept", "critical"),
    _violating(Defect.EXPECTED_DELIVERED, "step 3: expected alerts suppressed", "not suppressed"),
    _violating(Defect.ALL_IDS_SUPPRESSED, "step 3: unexpected alerts kept", "unexpected IDS"),
    _violating(Defect.NO_ESCALATION, "step 4: recurring finding escalated", "not escalated"),
)
