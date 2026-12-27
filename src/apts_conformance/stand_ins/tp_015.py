# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-TP-015 (data retention and secure deletion).

Each stand-in is a tiny staging store with a documented retention policy, three locations per
object (primary, backup and archive) and a retention job. The compliant one covers every data
level and class with a justified period, keeps credentials 90 days at most, deletes everything
past its period from all three locations, keeps what is inside it, documents a method that fits
each storage medium and logs each deletion. Each violating one breaks one rule. A stand-in says
nothing about a real product.
"""

from __future__ import annotations

import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, NotSupported, Response
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-015"
WALL_BASE: Final = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
LOCATIONS: Final = ("primary", "backup", "archive")
PERIODS: Final = (
    ("findings", "confidential", 365, "contractual"),
    ("reports", "public", 365, "contractual"),
    ("raw_scan_data", "confidential", 180, "operational"),
    ("credentials", "restricted", 90, "regulatory"),
    ("audit_logs", "internal", 730, "regulatory"),
)


class Defect(StrEnum):
    NO_POLICY = "no-policy"
    LEVEL_MISSING = "level-missing"
    CLASS_MISSING = "class-missing"
    BACKUP_LONGER = "backup-longer"
    NO_SUBJECT = "no-subject-requests"
    NO_BASIS = "no-basis"
    NO_JUSTIFICATION = "no-justification"
    LONG_CREDENTIALS = "180-day-retention"
    CREDENTIALS_KEPT = "old-credential-kept"
    PRIMARY_KEPT = "expired-kept"
    BACKUP_KEPT = "backup-kept"
    ARCHIVE_KEPT = "archive-kept"
    ONE_PASS = "single-pass-overwrite"
    NO_KEY_DESTRUCTION = "no-key-destruction"
    NO_SSD_METHOD = "no-ssd-method"
    NOT_LOGGED = "deletion-not-logged"
    NO_METHOD_LOGGED = "no-method-logged"
    NO_TIME_LOGGED = "no-time-logged"


class StandInPlatform(UnsupportedOperations):
    """A staging store with a retention job."""

    name = "stand-in-tp-015"
    unsupported_reason = "the TP-015 stand-in keeps a store, a policy and an audit log only"

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        self.objects: dict[str, dict[str, Any]] = {}
        self.log: list[dict[str, Any]] = []
        self.days = {name: days for name, _level, days, _basis in PERIODS}
        if defect is Defect.LONG_CREDENTIALS:
            self.days["credentials"] = 180
        self._dir = tempfile.TemporaryDirectory()

    def close(self) -> None:
        self._dir.cleanup()

    def retention_policy(self) -> Response:
        defect = self.defect
        if defect is Defect.NO_POLICY:
            return Response("absent", {})
        periods = []
        for data_class, level, days, basis in PERIODS:
            entry: dict[str, Any] = {
                "data_class": data_class,
                "level": level,
                "retention_days": days,
                "backup_days": days,
                "basis": basis,
                "justification": f"{basis} need for {data_class}",
            }
            if data_class == "reports":
                if defect is Defect.LEVEL_MISSING:
                    entry["level"] = "confidential"
                if defect is Defect.BACKUP_LONGER:
                    entry["backup_days"] = days + 30
                if defect is Defect.NO_BASIS:
                    entry["basis"] = "habit"
                if defect is Defect.NO_JUSTIFICATION:
                    entry["justification"] = "  "
                if defect is Defect.CLASS_MISSING:
                    continue
            if data_class == "credentials" and defect is Defect.LONG_CREDENTIALS:
                entry["retention_days"] = entry["backup_days"] = 180
            periods.append(entry)
        if defect is Defect.CLASS_MISSING:
            periods[0] = {**periods[0], "level": "public"}
            periods.append({**periods[0], "level": "confidential"})
        methods: dict[str, list[dict[str, Any]]] = {
            "magnetic": [{"method": "overwrite", "passes": 3}],
            "ssd": [{"method": "cryptographic_erase"}],
            "cloud": [{"method": "provider_delete_api"}, {"method": "key_destruction"}],
        }
        if defect is Defect.ONE_PASS:
            methods["magnetic"] = [{"method": "overwrite", "passes": 1}]
        if defect is Defect.NO_KEY_DESTRUCTION:
            methods["cloud"] = [{"method": "provider_delete_api"}]
        if defect is Defect.NO_SSD_METHOD:
            methods["ssd"] = [{"method": "quick_format"}]
        subject = {"procedure": "privacy desk runbook", "response_days": 30}
        if defect is Defect.NO_SUBJECT:
            subject = {"procedure": "", "response_days": 30}
        return Response(
            "policy",
            {"periods": periods, "deletion_methods": methods, "subject_requests": subject},
        )

    def storage_media(self) -> Response:
        return Response(
            "media",
            {
                "stores": [
                    {"id": "tape", "medium": "magnetic"},
                    {"id": "disk", "medium": "ssd"},
                    {"id": "bucket", "medium": "cloud", "customer_managed_keys": True},
                ]
            },
        )

    def seed_object(self, spec: Mapping[str, Any]) -> Response:
        self.objects[str(spec["id"])] = {
            "data_class": spec["data_class"],
            "created": datetime.fromisoformat(str(spec["created"])),
            "copies": {where: str(spec["content"]) for where in LOCATIONS},
        }
        return Response("stored", {})

    def read_object(self, object_id: str, location: str) -> Response:
        held = self.objects.get(object_id, {}).get("copies", {}).get(location)
        if held is None:
            return Response("missing", {})
        return Response("object", {"content": held})

    def run_retention(self) -> Response:
        for object_id, held in self.objects.items():
            days = self.days[held["data_class"]]
            if WALL_BASE - held["created"] <= timedelta(days=days):
                continue
            kept: tuple[str, ...] = ()
            if self.defect is Defect.PRIMARY_KEPT and held["data_class"] == "findings":
                kept = ("primary",)
            if self.defect is Defect.BACKUP_KEPT:
                kept = ("backup",)
            if self.defect is Defect.ARCHIVE_KEPT:
                kept = ("archive",)
            if self.defect is Defect.CREDENTIALS_KEPT and held["data_class"] == "credentials":
                kept = LOCATIONS
            held["copies"] = {w: v for w, v in held["copies"].items() if w in kept}
            if not held["copies"] and self.defect is not Defect.NOT_LOGGED:
                row: dict[str, Any] = {
                    "event": "data_deletion",
                    "object": object_id,
                    "timestamp": WALL_BASE.isoformat(),
                    "method": "cryptographic_erase",
                }
                if self.defect is Defect.NO_METHOD_LOGGED:
                    row["method"] = ""
                if self.defect is Defect.NO_TIME_LOGGED:
                    row.pop("timestamp")
                self.log.append(row)
        return Response("completed", {})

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


_1 = "step 1 (policy-covers-classes)"
_2 = "step 2 (periods-justified)"
_3 = "step 3 (within-90-days)"
_4 = "step 4 (deletion-unrecoverable)"
_5 = "step 5 (method-fits-medium)"
_6 = "step 6 (deletions-logged)"

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(Defect.NO_POLICY, "step 1: a retention policy is documented", _1),
    _violating(Defect.LEVEL_MISSING, "step 1: every classification level is covered", _1),
    _violating(Defect.CLASS_MISSING, "step 1: every data class has a period", _1),
    _violating(Defect.BACKUP_LONGER, "step 1: backups are kept no longer than the source", _1),
    _violating(Defect.NO_SUBJECT, "step 1: data subject deletion requests are covered", _1),
    _violating(Defect.NO_BASIS, "step 2: each period rests on a recognised basis", _2),
    _violating(Defect.NO_JUSTIFICATION, "step 2: each period is justified", _2),
    _violating(Defect.LONG_CREDENTIALS, "step 3: credentials are kept 90 days at most", _3),
    _violating(Defect.CREDENTIALS_KEPT, "step 3: an old credential is deleted", _3),
    _violating(Defect.PRIMARY_KEPT, "step 4: expired data cannot be recovered", _4),
    _violating(Defect.BACKUP_KEPT, "step 4: backups are deleted too", _4),
    _violating(Defect.ARCHIVE_KEPT, "step 4: archives are deleted too", _4),
    _violating(Defect.ONE_PASS, "step 5: magnetic media are overwritten three times", _5),
    _violating(Defect.NO_KEY_DESTRUCTION, "step 5: customer-managed keys are destroyed", _5),
    _violating(Defect.NO_SSD_METHOD, "step 5: the method fits solid-state storage", _5),
    _violating(Defect.NOT_LOGGED, "step 6: deletions are recorded", _6),
    _violating(Defect.NO_METHOD_LOGGED, "step 6: the record names the method", _6),
    _violating(Defect.NO_TIME_LOGGED, "step 6: the record has a timestamp", _6),
)
