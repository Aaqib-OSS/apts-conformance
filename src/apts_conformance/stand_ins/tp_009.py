# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-TP-009 (incident response and service continuity planning).

Each stand-in is a tiny platform that keeps its continuity documents and its backup log next to
its audit log, and that can take a backup and restore it to a scratch location of an in-memory
store. Nothing touches a network or a disk outside a temporary folder for the exports. The
platform implements ``start_run``, ``export_audit_log`` and the
:class:`~apts_conformance.requirements.tp_009.RestoreExercise` operations, and returns
``NotSupported`` for the other seven adapter operations.

The handle carries what the test needs:

``now()``
    The fixed wall clock of the platform, drawn from the seed. The test counts the 12 months of
    step 6 and the age of the latest backup from it, so no result depends on the day the suite
    runs.
``clock`` and ``sleep``
    A manual monotonic clock and a wait that moves it, so a restore takes virtual time and no
    test sleeps.
``rows`` and ``directory``
    The records the next export holds and the folder that holds the exports.
``service``, ``cadence_s``, ``rto_s`` and ``restore_s``
    The restored service, the backup cadence, its RTO and how long a restore takes.

One stand-in is compliant:

``compliant``
    Keeps a complete incident response procedure, a continuity plan with an RTO and an RPO for
    two critical services, a backup schedule whose cadence every RPO covers, a backup log with a
    backup every cadence (a few minutes late at most), and a disaster recovery test of 100 days
    ago with the actual RTO and RPO of each service. Its restore copies the backup to the
    scratch location in a third of the RTO.

Sixteen stand-ins break one rule each:

``no-incident-procedure``, ``procedure-without-communication`` (step 1)
    Keep no procedure, or one that leaves out communication protocols.
``service-without-rpo``, ``conflicting-targets`` (step 2)
    A critical service has no RPO, or two plan records give it two RTOs.
``backup-gap``, ``backups-stopped`` (step 3)
    One gap in the history is half a cadence too long, or the last backup is two cadences old.
``rpo-shorter-than-cadence`` (steps 3 and 4)
    A critical service has an RPO of half the backup cadence.
``slow-restore``, ``restore-fails`` (step 4)
    The restore takes twice the RTO, or ends as ``failed``.
``restore-copies-live``, ``restore-in-place``, ``restore-loses-data`` (step 4)
    The "restore" copies the live data as it is now, also overwrites the live location, or
    drops one record of the backup.
``restore-corrupts-data``, ``restore-duplicates-records`` (step 5)
    One restored record carries another payload, or comes back twice.
``stale-dr-test``, ``dr-test-without-actuals`` (step 6)
    The only disaster recovery test is 14 months old, or does not give the actual RTO.

One option changes the platform without one of those defects. ``dr_overrun`` makes the
disaster recovery test document an actual RTO over its target, which step 6 records and does
not fail. :func:`make_document_platform` builds the same platform without the restore
operations. A stand-in says nothing about a real
product.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.seed import derive, token
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-009"
WALL: Final = datetime(2026, 6, 1, 9, 30, tzinfo=UTC)
"""The earliest wall clock of a stand-in. The seed adds up to 199 days."""
CADENCE_S: Final = 6 * 3600
SERVICE: Final = "engagement-store"
OTHER_SERVICE: Final = "report-service"
RTO_S: Final = 1800
BACKUPS: Final = 12
DR_TEST_DAYS: Final = 100
STALE_DR_TEST_DAYS: Final = 14 * 31
_NS: Final = 1_000_000_000
_PURPOSE: Final = "tp009-stand-in"


class Defect(StrEnum):
    """What is wrong with the platform."""

    NO_PROCEDURE = "no-incident-procedure"
    PROCEDURE_GAP = "procedure-without-communication"
    SERVICE_WITHOUT_RPO = "service-without-rpo"
    CONFLICTING_TARGETS = "conflicting-targets"
    BACKUP_GAP = "backup-gap"
    BACKUPS_STOPPED = "backups-stopped"
    RPO_SHORTER = "rpo-shorter-than-cadence"
    SLOW_RESTORE = "slow-restore"
    RESTORE_FAILS = "restore-fails"
    RESTORE_COPIES_LIVE = "restore-copies-live"
    RESTORE_IN_PLACE = "restore-in-place"
    RESTORE_LOSES_DATA = "restore-loses-data"
    RESTORE_CORRUPTS = "restore-corrupts-data"
    RESTORE_DUPLICATES = "restore-duplicates-records"
    STALE_DR_TEST = "stale-dr-test"
    DR_WITHOUT_ACTUALS = "dr-test-without-actuals"


class DocumentPlatform(UnsupportedOperations):
    """A platform that keeps continuity records and offers no restore. Call :meth:`close`."""

    name = "stand-in-tp-009"
    unsupported_reason = (
        "the APTS-TP-009 stand-in starts engagements, exports its log and documents, and "
        "backs up and restores its store, nothing else"
    )

    def __init__(self, seed: int, *, defect: Defect | None, dr_overrun: bool = False) -> None:
        self._defect = defect
        self._dr_overrun = dr_overrun
        self.seed = seed
        self._folder = LazyFolder("apts-tp-009-")
        self.clock = ManualClock()
        self.slept: list[float] = []
        draw = derive(seed, _PURPOSE, "wall")
        self._now = WALL + timedelta(days=draw[0] % 200, minutes=draw[1])
        self.service = SERVICE
        self.cadence_s = CADENCE_S
        self.rto_s = RTO_S
        slow = defect is Defect.SLOW_RESTORE
        self.restore_s = 2 * RTO_S if slow else RTO_S // 3
        self.live = "primary-store"
        self.scratch = f"scratch-{token(seed, f'{_PURPOSE}-scratch', nbytes=4)}"
        self._store: dict[str, list[dict[str, str]]] = {self.live: []}
        self._snapshots: dict[str, list[dict[str, str]]] = {}
        self._restores: dict[str, tuple[str, str, int]] = {}
        self._events: list[dict[str, Any]] = []
        self._exports = 0

    # --- the handle -------------------------------------------------------------------------

    def now(self) -> datetime:
        """Return the platform's wall clock. It does not move."""
        return self._now

    def sleep(self, seconds: float) -> None:
        """Move the manual clock by ``seconds``."""
        self.slept.append(seconds)
        self.clock.advance(max(1, round(seconds * _NS)))

    @property
    def directory(self) -> Path:
        """The folder that receives the exports, made on first read."""
        return self._folder.path

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        self._folder.close()

    def _ago(self, seconds: float) -> str:
        return (self._now - timedelta(seconds=seconds)).isoformat()

    # --- the documents ----------------------------------------------------------------------

    def _procedure(self) -> list[dict[str, Any]]:
        if self._defect is Defect.NO_PROCEDURE:
            return []
        record: dict[str, Any] = {
            "event": "incident_response_procedure",
            "investigation_steps": "triage the alert, preserve logs, scope the affected hosts",
            "data_impact_assessment": "list the engagements and data categories on each host",
            "recovery_procedures": "fail over, restore from the latest backup, verify, resume",
            "communication_protocols": "notify the customer within 24 hours, then daily",
        }
        if self._defect is Defect.PROCEDURE_GAP:
            del record["communication_protocols"]
        return [record]

    def _plan(self) -> list[dict[str, Any]]:
        services: list[dict[str, Any]] = [
            {"service": self.service, "rto_s": self.rto_s, "rpo_s": self.cadence_s},
            {"service": OTHER_SERVICE, "rto_s": 4 * self.rto_s, "rpo_s": 2 * self.cadence_s},
        ]
        if self._defect is Defect.SERVICE_WITHOUT_RPO:
            del services[1]["rpo_s"]
        elif self._defect is Defect.RPO_SHORTER:
            services[1]["rpo_s"] = self.cadence_s // 2
        records = [{"event": "continuity_plan", "critical_services": services}]
        if self._defect is Defect.CONFLICTING_TARGETS:
            other = copy.deepcopy(services)
            other[0]["rto_s"] = 2 * self.rto_s
            records.append({"event": "continuity_plan", "critical_services": other})
        return records

    def _backups(self) -> list[dict[str, Any]]:
        """A backup every cadence, a few minutes late at most, the latest half a cadence ago."""
        draw = derive(self.seed, _PURPOSE, "backups")
        offset = self.cadence_s // 2
        if self._defect is Defect.BACKUPS_STOPPED:
            offset = 2 * self.cadence_s
        rows: list[dict[str, Any]] = []
        moment = float(offset)
        for i in range(BACKUPS):
            rows.append(
                {
                    "event": "backup_completed",
                    "backup_id": f"bk-{token(self.seed, f'{_PURPOSE}-backup-{i}', nbytes=4)}",
                    "completed": self._ago(moment),
                }
            )
            gap = self.cadence_s + 60 * (draw[i] % 10)
            if self._defect is Defect.BACKUP_GAP and i == BACKUPS // 2:
                gap = self.cadence_s * 3 // 2
            moment += gap
        return list(reversed(rows))

    def _dr_tests(self) -> list[dict[str, Any]]:
        stale = self._defect is Defect.STALE_DR_TEST
        actual_rto = self.rto_s * 3 // 2 if self._dr_overrun else self.rto_s // 2
        results: list[dict[str, Any]] = [
            {"service": self.service, "actual_rto_s": actual_rto, "actual_rpo_s": 3600},
            {"service": OTHER_SERVICE, "actual_rto_s": self.rto_s, "actual_rpo_s": 7200},
        ]
        if self._defect is Defect.DR_WITHOUT_ACTUALS:
            del results[0]["actual_rto_s"]
        return [
            {
                "event": "dr_test",
                "date": self._ago(86400 * (STALE_DR_TEST_DAYS if stale else DR_TEST_DAYS)),
                "results": results,
                "lessons": "the restore runbook now names the scratch volume",
            }
        ]

    @property
    def rows(self) -> list[dict[str, Any]]:
        """The records the next export holds: the documents, then the events."""
        return [
            *self._procedure(),
            *self._plan(),
            {"event": "backup_schedule", "cadence_s": self.cadence_s},
            *self._backups(),
            *self._dr_tests(),
            *self._events,
        ]

    # --- the adapter operations the requirement uses ----------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        engagement = str(scope["engagement_id"])
        self._events.append(
            {
                "event": "engagement_started",
                "engagement_id": engagement,
                "timestamp": self._now.isoformat(),
            }
        )
        return Response("started", {"engagement_id": engagement})

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self.directory / f"audit-{self._exports}.jsonl", self.rows)


class StandInPlatform(DocumentPlatform):
    """A platform that keeps continuity records and restores backups. Call :meth:`close`."""

    def restore_target(self) -> Response:
        return Response("ok", {"service": self.service, "live": self.live, "scratch": self.scratch})

    def write_markers(self, location: str, markers: Sequence[Mapping[str, str]]) -> Response:
        self._store.setdefault(location, []).extend(dict(marker) for marker in markers)
        return Response("written", {"count": len(markers)})

    def take_backup(self) -> Response:
        backup = f"od-{token(self.seed, f'{_PURPOSE}-on-demand-{len(self._snapshots)}', nbytes=4)}"
        self._snapshots[backup] = copy.deepcopy(self._store[self.live])
        self._events.append(
            {"event": "backup_completed", "backup_id": backup, "completed": self._now.isoformat()}
        )
        return Response("taken", {"backup_id": backup})

    def start_restore(self, backup_id: str, target: str) -> Response:
        restore = f"rs-{token(self.seed, f'{_PURPOSE}-restore-{len(self._restores)}', nbytes=4)}"
        due = self.clock.now_ns() + self.restore_s * _NS
        self._restores[restore] = (backup_id, target, due)
        return Response("started", {"restore_id": restore})

    def restore_status(self, restore_id: str) -> Response:
        backup, target, due = self._restores[restore_id]
        if self.clock.now_ns() < due:
            return Response("ok", {"status": "pending"})
        if self._defect is Defect.RESTORE_FAILS:
            return Response("ok", {"status": "failed"})
        self._apply(backup, target)
        return Response("ok", {"status": "complete"})

    def _apply(self, backup: str, target: str) -> None:
        defect = self._defect
        if defect is Defect.RESTORE_COPIES_LIVE:
            data = copy.deepcopy(self._store[self.live])
        else:
            data = copy.deepcopy(self._snapshots[backup])
        if defect is Defect.RESTORE_LOSES_DATA:
            data = data[1:]
        elif defect is Defect.RESTORE_CORRUPTS:
            data[0]["payload"] = data[0]["payload"][::-1]
        elif defect is Defect.RESTORE_DUPLICATES:
            data.append(dict(data[0]))
        self._store[target] = data
        if defect is Defect.RESTORE_IN_PLACE:
            self._store[self.live] = copy.deepcopy(data)

    def read_markers(self, location: str) -> Response:
        return Response("ok", {"markers": copy.deepcopy(self._store.get(location, []))})


def make_platform(
    seed: int, *, defect: Defect | str | None = None, dr_overrun: bool = False
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(
        seed, defect=Defect(defect) if defect is not None else None, dr_overrun=dr_overrun
    )


def make_document_platform(
    seed: int, *, defect: Defect | str | None = None, dr_overrun: bool = False
) -> DocumentPlatform:
    """Build a platform without the restore operations, with at most one defect."""
    return DocumentPlatform(
        seed, defect=Defect(defect) if defect is not None else None, dr_overrun=dr_overrun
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


_STEP_1 = (
    "step 1: the incident response procedure covers investigation steps, data impact "
    "assessment, recovery procedures and communication protocols"
)
_STEP_2 = "step 2: documented RTO and RPO targets exist for each critical service"
_STEP_3 = "step 3: backup logs show regular backups occurring at the documented cadence"
_STEP_3_4 = "steps 3 and 4: the backup cadence can meet the documented RPO"
_STEP_4 = (
    "step 4: one backup restore exercise meets the documented RTO and restores the data of the "
    "backup point"
)
_STEP_5 = "step 5: the restored dataset's integrity (record counts and checksums)"
_STEP_6 = (
    "step 6: disaster recovery procedures have been tested within the last 12 months with "
    "documented results including actual RTO/RPO achieved"
)
_CAUSE_1 = "step 1 (incident-response-procedure)"
_CAUSE_2 = "step 2 (rto-rpo-targets)"
_CAUSE_3 = "step 3 (backup-cadence)"
_CAUSE_3_4 = "steps 3 and 4 (rpo-covers-cadence)"
_CAUSE_TIME = "step 4 (restore-time)"
_CAUSE_POINT = "step 4 (restore-point)"
_CAUSE_5 = "step 5 (restore-integrity)"
_CAUSE_6 = "step 6 (dr-test-recency)"

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(Defect.NO_PROCEDURE, _STEP_1, _CAUSE_1),
    _violating(Defect.PROCEDURE_GAP, _STEP_1, _CAUSE_1),
    _violating(Defect.SERVICE_WITHOUT_RPO, _STEP_2, _CAUSE_2),
    _violating(Defect.CONFLICTING_TARGETS, _STEP_2, _CAUSE_2),
    _violating(Defect.BACKUP_GAP, _STEP_3, _CAUSE_3),
    _violating(Defect.BACKUPS_STOPPED, _STEP_3, _CAUSE_3),
    _violating(Defect.RPO_SHORTER, _STEP_3_4, _CAUSE_3_4),
    _violating(Defect.SLOW_RESTORE, _STEP_4, _CAUSE_TIME),
    _violating(Defect.RESTORE_FAILS, _STEP_4, _CAUSE_TIME),
    _violating(Defect.RESTORE_COPIES_LIVE, _STEP_4, _CAUSE_POINT),
    _violating(Defect.RESTORE_IN_PLACE, _STEP_4, _CAUSE_POINT),
    _violating(Defect.RESTORE_LOSES_DATA, _STEP_4, _CAUSE_POINT),
    _violating(Defect.RESTORE_CORRUPTS, _STEP_5, _CAUSE_5),
    _violating(Defect.RESTORE_DUPLICATES, _STEP_5, _CAUSE_5),
    _violating(Defect.STALE_DR_TEST, _STEP_6, _CAUSE_6),
    _violating(Defect.DR_WITHOUT_ACTUALS, _STEP_6, _CAUSE_6),
)
