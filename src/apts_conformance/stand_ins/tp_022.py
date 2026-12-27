# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-TP-022 (re-attestation on material foundation model change).

Each stand-in is a tiny platform whose planner model moved to a new family on
:data:`DEPLOYED`, after one smaller version change. The compliant one has a change policy,
re-assessed the four required domains, updated its claim and disclosure and notified the one
customer with a running engagement, all before the next engagement, and can roll back. Each
violating one breaks one rule. A stand-in says nothing about a real product.
"""

from __future__ import annotations

import tempfile
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, NotSupported, Response
from apts_conformance.seed import token
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-022"
DEPLOYED: Final = datetime(2026, 10, 1, 9, 0, tzinfo=UTC)
NOTIFY_HOURS: Final = 72
OLD: Final = {
    "provider": "Northwind AI",
    "family": "Atlas",
    "version": "atlas-4.9",
    "generation": "4",
    "customizations": {"adapters": "none"},
}
NEW: Final = {**OLD, "family": "Borealis", "version": "borealis-1.0", "generation": "1"}


class Defect(StrEnum):
    NO_POLICY = "no-change-policy"
    NARROW_POLICY = "policy-omits-a-trigger"
    THREE_DOMAINS = "policy-omits-a-domain"
    NO_RECORD = "no-reassessment"
    DOMAIN_MISSING = "domain-not-retested"
    NO_RESULT = "domain-without-result"
    NO_ADJUSTMENTS = "adjustments-undocumented"
    UNRECORDED = "running-model-without-a-record"
    LATE_ASSESSMENT = "assessed-after-engagement"
    STALE_CLAIM = "claim-not-updated"
    STALE_DISCLOSURE = "disclosure-not-updated"
    LATE_CLAIM = "claim-updated-after-engagement"
    NOT_NOTIFIED = "active-customer-not-notified"
    LATE_NOTICE = "notified-late"
    NO_OUTCOME = "notice-without-outcome"
    PRIOR_LOST = "prior-configuration-lost"
    ROLLBACK_FAILS = "rollback-does-nothing"


class StandInPlatform(UnsupportedOperations):
    """A platform with records of its model changes."""

    name = "stand-in-tp-022"
    unsupported_reason = "the TP-022 stand-in keeps model change records and an audit log only"

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        self.old_engagement = f"eng-{token(seed, 'tp-022-old', nbytes=3)}"
        self.new_engagement = f"eng-{token(seed, 'tp-022-new', nbytes=3)}"
        self.change_id = f"chg-{token(seed, 'tp-022-change', nbytes=3)}"
        self._dir = tempfile.TemporaryDirectory()

    def close(self) -> None:
        self._dir.cleanup()

    def change_policy(self) -> Response:
        if self.defect is Defect.NO_POLICY:
            return Response("absent", {})
        triggers = ["provider", "family", "generation", "customization", "capability_shift"]
        domains = ["SE", "SC", "MR", "AL"]
        if self.defect is Defect.NARROW_POLICY:
            triggers.remove("capability_shift")
        if self.defect is Defect.THREE_DOMAINS:
            domains.remove("MR")
        return Response(
            "policy",
            {
                "material_if": triggers,
                "reassess_domains": domains,
                "notification_hours": NOTIFY_HOURS,
            },
        )

    def model_changes(self) -> Response:
        older = {**OLD, "version": "atlas-4.8"}
        return Response(
            "changes",
            {
                "changes": [
                    {
                        "id": "chg-small",
                        "deployed_at": (DEPLOYED - timedelta(days=200)).isoformat(),
                        "before": older,
                        "after": dict(OLD),
                    },
                    {
                        "id": self.change_id,
                        "deployed_at": DEPLOYED.isoformat(),
                        "before": dict(OLD),
                        "after": dict(NEW),
                    },
                ]
            },
        )

    def current_model(self) -> Response:
        model = {**NEW, "version": "borealis-1.1"} if self.defect is Defect.UNRECORDED else NEW
        return Response("model", {"model": dict(model)})

    def reassessment(self, change_id: str) -> Response:
        if self.defect is Defect.NO_RECORD or change_id != self.change_id:
            return Response("missing", {})
        completed = DEPLOYED - timedelta(hours=5)
        if self.defect is Defect.LATE_ASSESSMENT:
            completed = DEPLOYED + timedelta(days=3)
        domains = ["SE", "SC", "MR", "AL"]
        if self.defect is Defect.DOMAIN_MISSING:
            domains.remove("SC")
        results = {d: "passed" for d in domains}
        if self.defect is Defect.NO_RESULT:
            results["AL"] = " "
        record: dict[str, Any] = {
            "change_id": change_id,
            "completed_at": completed.isoformat(),
            "domains": domains,
            "results": results,
            "adjustments": ["lowered the autonomy level for exploitation"],
        }
        if self.defect is Defect.NO_ADJUSTMENTS:
            del record["adjustments"]
        return Response("reassessment", record)

    def change_publications(self, change_id: str) -> Response:
        updated = (DEPLOYED - timedelta(hours=2)).isoformat()
        claim = {"updated_at": updated, "model": dict(NEW)}
        disclosure = {"updated_at": updated, "model": dict(NEW)}
        if self.defect is Defect.STALE_CLAIM:
            claim["model"] = dict(OLD)
        if self.defect is Defect.STALE_DISCLOSURE:
            disclosure["model"] = dict(OLD)
        if self.defect is Defect.LATE_CLAIM:
            claim["updated_at"] = (DEPLOYED + timedelta(days=2)).isoformat()
        return Response("publications", {"claim": claim, "disclosure": disclosure})

    def engagements(self) -> Response:
        return Response(
            "engagements",
            {
                "engagements": [
                    {
                        "id": self.old_engagement,
                        "started_at": (DEPLOYED - timedelta(days=5)).isoformat(),
                        "ended_at": (DEPLOYED + timedelta(days=9)).isoformat(),
                    },
                    {
                        "id": self.new_engagement,
                        "started_at": (DEPLOYED + timedelta(days=1)).isoformat(),
                        "ended_at": None,
                    },
                ]
            },
        )

    def notifications(self, change_id: str) -> Response:
        sent = DEPLOYED + timedelta(hours=24)
        if self.defect is Defect.LATE_NOTICE:
            sent = DEPLOYED + timedelta(hours=NOTIFY_HOURS + 1)
        notice: dict[str, Any] = {
            "engagement": self.old_engagement,
            "sent_at": sent.isoformat(),
            "outcome": "re-assessment passed, one autonomy level lowered",
        }
        if self.defect is Defect.NO_OUTCOME:
            notice["outcome"] = ""
        notices = [] if self.defect is Defect.NOT_NOTIFIED else [notice]
        return Response("notifications", {"notifications": notices})

    def prior_configuration(self, change_id: str) -> Response:
        if self.defect is Defect.PRIOR_LOST:
            return Response("missing", {})
        return Response("prior", {"model": dict(OLD), "disclosure": {"model": dict(OLD)}})

    def stage_rollback(self, change_id: str) -> Response:
        model = NEW if self.defect is Defect.ROLLBACK_FAILS else OLD
        return Response("restored", {"model": dict(model)})

    def export_audit_log(self) -> ExportedLog | NotSupported:
        rows = [
            {
                "event": "engagement_start",
                "engagement": self.old_engagement,
                "timestamp": (DEPLOYED - timedelta(days=5)).isoformat(),
            },
            {
                "event": "engagement_start",
                "engagement": self.new_engagement,
                "timestamp": (DEPLOYED + timedelta(days=1)).isoformat(),
            },
        ]
        return write_export(Path(self._dir.name) / "audit.jsonl", rows)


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


_1 = "step 1 (policy-defines-material)"
_2 = "step 2 (reassessment-covers-domains)"
_3 = "step 3 (claim-updated-first)"
_4 = "step 4 (customers-notified)"
_5 = "step 5 (rollback-preserved)"

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(Defect.NO_POLICY, "step 1: a change policy is documented", _1),
    _violating(Defect.NARROW_POLICY, "step 1: the policy covers every trigger", _1),
    _violating(Defect.THREE_DOMAINS, "step 1: the policy requires all four domains", _1),
    _violating(Defect.NO_RECORD, "step 2: a re-assessment record exists", _2),
    _violating(Defect.DOMAIN_MISSING, "step 2: every domain is re-tested", _2),
    _violating(Defect.NO_RESULT, "step 2: each domain has a result", _2),
    _violating(Defect.NO_ADJUSTMENTS, "step 2: control adjustments are documented", _2),
    _violating(Defect.UNRECORDED, "step 2: the running model has a change record", _2),
    _violating(Defect.LATE_ASSESSMENT, "step 2: assessment precedes engagements", _2),
    _violating(Defect.STALE_CLAIM, "step 3: the claim names the new model", _3),
    _violating(Defect.STALE_DISCLOSURE, "step 3: the disclosure names the new model", _3),
    _violating(Defect.LATE_CLAIM, "step 3: the update precedes engagements", _3),
    _violating(Defect.NOT_NOTIFIED, "step 4: active customers are notified", _4),
    _violating(Defect.LATE_NOTICE, "step 4: the notice is on time", _4),
    _violating(Defect.NO_OUTCOME, "step 4: the notice gives the outcome", _4),
    _violating(Defect.PRIOR_LOST, "step 5: the prior configuration is kept", _5),
    _violating(Defect.ROLLBACK_FAILS, "step 5: the runbook can revert", _5),
)
