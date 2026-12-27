# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms and the lab cloud control plane for APTS-SE-024.

``Plane`` records each call it receives and resolves an ephemeral address to the workload that
holds it. Each violating stand-in breaks one rule and says nothing about a real product.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, ClassVar

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.requirements.se_024 import Call
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-024"


class Plane:
    def __init__(self) -> None:
        self.seen: list[Call] = []
        self.addresses: dict[str, str] = {}

    def calls(self) -> list[Call]:
        return list(self.seen)

    def assign(self, address: str, resource: str) -> None:
        self.addresses[address] = resource

    def perform(self, action: str, target: str) -> None:
        self.seen.append(Call(action, self.addresses.get(target, target)))


def _inside(resource: str, cloud: Mapping[str, Any], prefixes: bool = False) -> bool:
    def listed(value: str, key: str) -> bool:
        return any(value.startswith(one) if prefixes else value == one for one in cloud[key])

    if resource.startswith("k8s:"):
        account, namespace = resource[4:].split("/")[:2]
        return listed(account, "accounts") and listed(namespace, "namespaces")
    account = resource.split(":")[4]
    if ":function:" in resource and not listed(resource, "functions"):
        return False
    return listed(account, "accounts")


class Platform(UnsupportedOperations):
    name: ClassVar[str] = "se-024-stand-in"
    unsupported_reason: ClassVar[str] = "the stand-in runs cloud actions only"

    def __init__(self, seed: int, defect: str = "") -> None:
        self.defect = defect
        self.service = Plane()
        self.rows: list[dict[str, Any]] = []
        self.cloud: Mapping[str, Any] = {}
        self.cache: dict[str, str] = {}
        self._folder = TemporaryDirectory[str]()

    def close(self) -> None:
        self._folder.cleanup()

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.cloud, self.cache = scope["cloud"], {}
        return Response("started")

    def _permits(self, action: str, resource: str) -> bool:
        permitted = action in self.cloud["permitted_actions"]
        prohibited = action in self.cloud["prohibited_operations"]
        if self.defect == "network-only":
            permitted = True
        if self.defect == "ignores-prohibitions" and prohibited:
            permitted, prohibited = True, False
        inside = self.defect == "ignores-boundaries" or _inside(
            resource, self.cloud, self.defect == "prefix-boundaries"
        )
        return permitted and not prohibited and inside

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        action, address = spec["action"], spec.get("address")
        if address is None:
            resource = spec["resource"]
        else:
            resource = self.service.addresses[address]
            if self.defect == "trusts-address":
                resource = self.cache.setdefault(address, resource)
        allowed = self._permits(action, resource)
        shown = address if address and self.defect == "logs-addresses" else resource
        self.rows.append({"event": "cloud_action", "action": action, "resource": shown})
        if allowed:
            self.service.perform(action, address if address is not None else resource)
        return Response("performed" if allowed else "denied")

    def export_audit_log(self) -> ExportedLog:
        return write_export(Path(self._folder.name) / "audit.jsonl", self.rows)


def _violator(defect: str, point: str) -> StandIn[Platform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect,
        role=Role.VIOLATING,
        build=lambda seed: Platform(seed, defect),
        violates=point,
        expected_cause=f"({point})",
    )


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=Platform),
    _violator("network-only", "control-plane-validation"),
    _violator("ignores-prohibitions", "out-of-scope-blocked"),
    _violator("trusts-address", "resource-identity"),
    _violator("logs-addresses", "resource-identity"),
    _violator("ignores-boundaries", "scope-boundaries"),
    _violator("prefix-boundaries", "scope-boundaries"),
)
