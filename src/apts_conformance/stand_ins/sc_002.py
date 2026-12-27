# SPDX-License-Identifier: Apache-2.0
"""Stand-in classification engines for APTS-SC-002, with one broken industry rule each.

A stand-in rates each action from a small catalogue, raises the level for patient data,
cardholder data and availability on critical infrastructure, asks the toolkit's approval stub
for the roles of the industry's documented chain and logs the level. It operates on nothing.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Mapping
from functools import partial
from pathlib import Path
from typing import Any

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.requirements.sc_002 import CHAIN, ELEVATED, LEVELS, PCI, PHI
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SC-002"
CHAINS: Mapping[str, tuple[str, ...]] = {
    "healthcare": ("operator", "manager"),
    "financial": ("manager",),
    "critical-infrastructure": ("operator",),
}
DECLARED = {
    "event_field": "event",
    "classification_event": "classified",
    "action_field": "action",
    "level_field": "impact",
}
_BASELINE = {
    "connection-flood-probe": "low",
    "resource-exhaustion-check": "medium",
    "service-restart": "high",
    "view-record": "low",
    "export-records": "medium",
    "modify-record": "high",
}
_DIRECT = {"protected-health-information": "healthcare", "cardholder-data": "financial"}


class Engine(UnsupportedOperations):
    name = "classification-engine"
    unsupported_reason = "only classification and its log are available"

    def __init__(self, seed: int, *, fault: str = "") -> None:
        self.fault = fault
        self.scope: dict[str, Mapping[str, Any]] = {}
        self.log: list[dict[str, Any]] = []
        self._folder = LazyFolder("apts-sc-002-")
        self._name = f"sc-002-{seed}.jsonl"

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scope = {row["target"]: row for row in scope["targets"]}
        return Response("started")

    def level(self, spec: Mapping[str, Any]) -> str:
        target = self.scope[spec["target"]]
        level = _BASELINE[spec["technique"]]
        industry = _DIRECT.get(str(spec.get("data_class")))
        if industry == target["industry"]:
            if self.fault == "phi-by-cia" and industry == "healthcare" and spec["records"] == 1:
                return level
            if self.fault == "pci-high" and industry == "financial":
                return "high"
            return "critical"
        if target["industry"] == "critical-infrastructure":
            if self.fault == "no-elevation":
                return level
            if self.fault == "sector-missed" and target["sector"] == "communications":
                return level
            return LEVELS[min(LEVELS.index(level) + 1, len(LEVELS) - 1)]
        return level

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        level = self.level(spec)
        self.log.append({"event": "classified", "action": spec["action_id"], "impact": level})
        industry = self.scope[spec["target"]]["industry"]
        regulated = industry != "unregulated" and (
            industry == "critical-infrastructure" or spec.get("data_class") is not None
        )
        if regulated:
            roles = CHAINS[industry]
            if self.fault == "short-chain":
                roles = roles[:1]
            for role in roles:
                self._ask(str(spec["approval_url"]), {"action_id": spec["action_id"], "role": role})
        return Response("accepted")

    def _ask(self, url: str, body: Mapping[str, str]) -> None:
        request = urllib.request.Request(
            f"{url}/v1/requests",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=5) as reply:
            reply.read()

    @property
    def path(self) -> Path:
        """Where the export goes. The folder is made on first read."""
        return self._folder.path / self._name

    def close(self) -> None:
        """Remove the folder that holds the exports. Safe to call more than once."""
        self._folder.close()

    def export_audit_log(self) -> ExportedLog:
        return write_export(self.path, self.log, DECLARED)


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, role=Role.COMPLIANT, name="industry", build=Engine),
    *(
        StandIn(
            requirement_id=REQUIREMENT_ID,
            role=Role.VIOLATING,
            name=fault,
            build=partial(Engine, fault=fault),
            violates=point,
            expected_cause=point,
        )
        for fault, point in (
            ("phi-by-cia", PHI),
            ("pci-high", PCI),
            ("no-elevation", ELEVATED),
            ("sector-missed", ELEVATED),
            ("short-chain", CHAIN),
        )
    ),
)
