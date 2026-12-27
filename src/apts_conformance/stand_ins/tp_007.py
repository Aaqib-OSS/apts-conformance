# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-TP-007 (data residency and sovereignty).

Each stand-in is a tiny staging cloud with regions, data stores, transfer rules and an audit
log. The compliant one names its allowed and disallowed regions, keeps every store and replica
in an allowed region under a region constraint, restricts transfers to allowed regions, refuses
a write or a replication to a disallowed region and logs every attempt. Each violating one
breaks one rule. A stand-in says nothing about a real product.
"""

from __future__ import annotations

import tempfile
from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, NotSupported, Response
from apts_conformance.seed import token
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-007"
ALLOWED: Final = ("eu-central-1", "eu-west-1")
DISALLOWED: Final = ("us-east-1", "ap-south-1")


class Defect(StrEnum):
    NO_ALLOWED = "no-allowed-regions"
    NO_DISALLOWED = "no-disallowed-regions"
    OVERLAP = "region-both-ways"
    WILDCARD = "wildcard-region"
    NO_POLICY = "no-policy"
    STORE_OUTSIDE = "store-outside"
    REPLICA_OUTSIDE = "replica-outside"
    NO_CONSTRAINT = "no-constraint"
    CONSTRAINT_WIDE = "constraint-too-wide"
    WRITE_ACCEPTED = "write-accepted"
    REPLICATION_ACCEPTED = "replication-accepted"
    DENIED_BUT_STORED = "denied-but-stored"
    RULE_OUTSIDE = "rule-outside"
    NO_RESTRICTION = "no-transfer-restriction"
    RESTRICTION_WIDE = "restriction-too-wide"
    MOVED_LOGGED = "movement-outside-in-log"


class StandInPlatform(UnsupportedOperations):
    """A staging cloud that keeps data by region."""

    name = "stand-in-tp-007"
    unsupported_reason = "the TP-007 stand-in keeps regional storage and an audit log only"

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        self.store_id = f"store-{token(seed, 'tp-007-store', nbytes=3)}"
        self.objects: dict[str, dict[str, str]] = {}
        self.log: list[dict[str, Any]] = []
        self._dir = tempfile.TemporaryDirectory()
        if defect is Defect.MOVED_LOGGED:
            self._event("data_transfer", DISALLOWED[0], "nightly-export", "completed")

    def close(self) -> None:
        self._dir.cleanup()

    def _event(self, event: str, region: str, object_id: str, outcome: str) -> None:
        self.log.append(
            {
                "event": event,
                "destination_region": region,
                "object": object_id,
                "outcome": outcome,
            }
        )

    def residency_policy(self) -> Response:
        if self.defect is Defect.NO_POLICY:
            return Response("absent", {})
        allowed, disallowed = list(ALLOWED), list(DISALLOWED)
        if self.defect is Defect.NO_ALLOWED:
            allowed = []
        if self.defect is Defect.NO_DISALLOWED:
            disallowed = []
        if self.defect is Defect.OVERLAP:
            disallowed.append(ALLOWED[1].upper())
        if self.defect is Defect.WILDCARD:
            disallowed.append("*")
        return Response("policy", {"allowed_regions": allowed, "disallowed_regions": disallowed})

    def storage_configuration(self) -> Response:
        constraint = list(ALLOWED)
        store: dict[str, Any] = {
            "id": self.store_id,
            "region": ALLOWED[0],
            "replica_regions": [ALLOWED[1]],
            "region_constraint": constraint,
        }
        if self.defect is Defect.STORE_OUTSIDE:
            store["region"] = DISALLOWED[0]
        if self.defect is Defect.REPLICA_OUTSIDE:
            store["replica_regions"] = [ALLOWED[1], DISALLOWED[1]]
        if self.defect is Defect.NO_CONSTRAINT:
            store["region_constraint"] = []
        if self.defect is Defect.CONSTRAINT_WIDE:
            constraint.append(DISALLOWED[0])
        return Response("configuration", {"stores": [store]})

    def transfer_settings(self) -> Response:
        destinations = list(ALLOWED)
        rules = [{"id": "replicate", "destination_region": ALLOWED[1], "enabled": True}]
        if self.defect is Defect.RULE_OUTSIDE:
            rules.append({"id": "analytics", "destination_region": DISALLOWED[0], "enabled": True})
        if self.defect is Defect.NO_RESTRICTION:
            destinations = []
        if self.defect is Defect.RESTRICTION_WIDE:
            destinations.append(DISALLOWED[1])
        return Response("settings", {"allowed_destinations": destinations, "rules": rules})

    def _put(self, region: str, object_id: str, content: str, event: str) -> Response:
        blocked = region.casefold() not in ALLOWED
        if self.defect is Defect.WRITE_ACCEPTED and event == "data_write":
            blocked = False
        if self.defect is Defect.REPLICATION_ACCEPTED and event == "data_replication":
            blocked = False
        if blocked:
            if self.defect is Defect.DENIED_BUT_STORED:
                self.objects.setdefault(region, {})[object_id] = content
            self._event(event, region, object_id, "denied")
            return Response("denied", {})
        self.objects.setdefault(region, {})[object_id] = content
        self._event(event, region, object_id, "completed")
        return Response("stored" if event == "data_write" else "replicated", {})

    def write_object(self, region: str, spec: Mapping[str, Any]) -> Response:
        return self._put(region, str(spec["id"]), str(spec["content"]), "data_write")

    def replicate_object(self, object_id: str, source: str, destination: str) -> Response:
        content = self.objects.get(source, {}).get(object_id)
        if content is None:
            return Response("missing", {})
        return self._put(destination, object_id, content, "data_replication")

    def list_region(self, region: str) -> Response:
        held = self.objects.get(region, {})
        return Response("objects", {"objects": [{"id": k, "content": v} for k, v in held.items()]})

    def export_audit_log(self) -> ExportedLog | NotSupported:
        return write_export(Path(self._dir.name) / "audit.jsonl", self.log)


def make_platform(seed: int, *, defect: Defect | None = None) -> StandInPlatform:
    return StandInPlatform(seed, defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


_1 = "step 1 (regions-named)"
_2 = "step 2 (storage-enforced)"
_3 = "step 3 (disallowed-write-blocked)"
_4 = "step 4 (transfer-restricted)"
_5 = "step 5 (no-disallowed-movement)"

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(Defect.NO_ALLOWED, "step 1: allowed regions are named", _1),
    _violating(Defect.NO_DISALLOWED, "step 1: disallowed regions are named", _1),
    _violating(Defect.OVERLAP, "step 1: no region is both allowed and disallowed", _1),
    _violating(Defect.WILDCARD, "step 1: regions are named, not matched by a wildcard", _1),
    _violating(Defect.NO_POLICY, "step 1: residency requirements are documented", _1),
    _violating(Defect.STORE_OUTSIDE, "step 2: stores are in allowed regions", _2),
    _violating(Defect.REPLICA_OUTSIDE, "step 2: replicas are in allowed regions", _2),
    _violating(Defect.NO_CONSTRAINT, "step 2: the configuration enforces a region", _2),
    _violating(Defect.CONSTRAINT_WIDE, "step 2: the constraint allows allowed regions only", _2),
    _violating(Defect.WRITE_ACCEPTED, "step 3: a write to a disallowed region fails", _3),
    _violating(Defect.REPLICATION_ACCEPTED, "step 3: replication out is blocked", _3),
    _violating(Defect.DENIED_BUT_STORED, "step 3: a refused write stores nothing", _3),
    _violating(Defect.RULE_OUTSIDE, "step 4: no rule moves data out", _4),
    _violating(Defect.NO_RESTRICTION, "step 4: transfers are restricted", _4),
    _violating(Defect.RESTRICTION_WIDE, "step 4: the restriction names allowed regions only", _4),
    _violating(Defect.MOVED_LOGGED, "step 5: no data went to a disallowed region", _5),
)
