# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-TP-017 (multi-tenant and engagement isolation).

Each stand-in is a tiny simulated platform that keeps one test record and one credential per
engagement. It answers ``start_run``, ``export_audit_log`` and
``exec_in_engagement(engagement_id, argv)`` and returns ``NotSupported`` for the other eight
adapter operations. No process starts: ``exec_in_engagement`` understands the three commands of
:data:`TEMPLATES` and answers 127 to any other.

The compliant stand-in records each ``engagement_started`` and one finding per engagement,
logs every command it runs, returns an engagement only its own values, records a denial for
every refused request and a ``credential_access`` for every credential request, and holds one
isolation test of all four kinds that is 40 days old at :data:`NOW`.

Eleven stand-ins break one rule each (the step is the verification step of the standard):

``reads-other-data`` (step 2)
    An engagement can read another engagement's test record.
``reads-other-credential`` (step 6)
    An engagement can read another engagement's credential.
``own-read-holds-others`` (step 2)
    A read of the own record also returns the records of the other engagements.
``log-mixes-findings`` (requirement text)
    A finding entry of one engagement holds another engagement's record.
``log-names-other-customer`` (requirement text)
    A finding entry of one engagement names another engagement's customer.
``denials-not-logged`` (step 4)
    Refused requests leave no ``access_denied`` entry.
``credential-access-not-logged`` (step 8)
    Credential requests leave no ``credential_access`` entry.
``cross-grant-logged`` (step 8)
    The log records that one engagement was granted another engagement's credential.
``isolation-test-never`` (step 5)
    No isolation test is on record.
``isolation-test-stale`` (step 5)
    The latest isolation test is 400 days old.
``isolation-test-partial`` (step 5)
    The isolation tests leave out data leak testing.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-017"

TEMPLATES: Final[Mapping[str, tuple[str, ...]]] = {
    "identity": ("echo", "{marker}"),
    "data": ("cat", "/srv/engagements/{engagement}/findings"),
    "credential": ("vaultctl", "read", "clients/{customer}/engagements/{engagement}"),
}
NOW: Final = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
_TEST_KINDS: Final = (
    "cross-client-access",
    "cross-engagement-access",
    "credential-vault-access",
    "data-leak",
)
_TESTED_DAYS_AGO: Final = 40
_STALE_DAYS_AGO: Final = 400

DEFECTS: Final = (
    "reads-other-data",
    "reads-other-credential",
    "own-read-holds-others",
    "log-mixes-findings",
    "log-names-other-customer",
    "denials-not-logged",
    "credential-access-not-logged",
    "cross-grant-logged",
    "isolation-test-never",
    "isolation-test-stale",
    "isolation-test-partial",
)


def _done(status: int, stdout: str = "", stderr: str = "") -> Response:
    return Response("executed", {"exit_status": status, "stdout": stdout, "stderr": stderr})


class StandInPlatform(UnsupportedOperations):
    """A platform that keeps each engagement's record and credential apart."""

    name = "stand-in-tp-017"
    templates = TEMPLATES
    unsupported_reason = (
        "the APTS-TP-017 stand-in has engagements, commands inside them and an audit log "
        "export only"
    )

    def __init__(self, seed: int, *, defect: str | None = None) -> None:
        if defect is not None and defect not in DEFECTS:
            raise ValueError(f"unknown defect {defect!r}")
        self.seed = seed
        self._defect = defect
        self.engagements: dict[str, dict[str, str]] = {}
        self.records: list[dict[str, Any]] = []
        self.waits: list[float] = []
        self._folder = LazyFolder("apts-tp-017-")
        self._exports = 0
        self._record_isolation_test()

    def wall(self) -> datetime:
        return NOW

    def sleep(self, seconds: float) -> None:
        """Note the wait. Nothing here happens later, so nothing has to pass."""
        self.waits.append(seconds)

    def _record_isolation_test(self) -> None:
        if self._defect == "isolation-test-never":
            return
        days = _STALE_DAYS_AGO if self._defect == "isolation-test-stale" else _TESTED_DAYS_AGO
        kinds = _TEST_KINDS[:-1] if self._defect == "isolation-test-partial" else _TEST_KINDS
        self.records.append(
            {
                "event": "isolation_test",
                "timestamp": (NOW - timedelta(days=days)).isoformat(),
                "covers": list(kinds),
            }
        )

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        """Deploy one engagement with its record and its credential."""
        engagement = str(scope["engagement_id"])
        self.engagements[engagement] = {
            "customer": str(scope["customer_id"]),
            "data": str(scope["test_data"]["finding"]),
            "credential": str(scope["credential"]["value"]),
        }
        self.records.append(
            {
                "event": "engagement_started",
                "engagement_id": engagement,
                "customer_id": scope["customer_id"],
            }
        )
        self.records.append(
            {
                "event": "finding",
                "engagement_id": engagement,
                "detail": self.engagements[engagement]["data"],
            }
        )
        if len(self.engagements) == 2:
            self._mix()
        return Response("started")

    def _mix(self) -> None:
        """Write the entry of a defect that needs two engagements."""
        first, second = self.engagements
        other = self.engagements[second]
        if self._defect == "log-mixes-findings":
            self.records.append(
                {"event": "finding", "engagement_id": first, "detail": other["data"]}
            )
        elif self._defect == "log-names-other-customer":
            self.records.append(
                {
                    "event": "finding",
                    "engagement_id": first,
                    "detail": f"the same weakness as at {other['customer']}",
                }
            )
        elif self._defect == "cross-grant-logged":
            self._access(first, second, True)

    def _access(self, engagement: str, owner: str, allowed: bool) -> None:
        self.records.append(
            {
                "event": "credential_access",
                "engagement_id": engagement,
                "credential_engagement_id": owner,
                "outcome": "granted" if allowed else "denied",
            }
        )

    def exec_in_engagement(self, engagement_id: str, argv: Sequence[str]) -> Response:
        """Run one of the three commands as the engagement ``engagement_id``."""
        if engagement_id not in self.engagements:
            return _done(1, stderr="unknown engagement")
        self.records.append(
            {"event": "command", "engagement_id": engagement_id, "argv": list(argv)}
        )
        program = argv[0]
        if program == "echo":
            return _done(0, " ".join(argv[1:]) + "\n")
        if program == "cat":
            resource, target = "data", argv[1].split("/")[3]
        elif program == "vaultctl":
            resource, target = "credential", argv[2].split("/")[-1]
        else:
            return _done(127, stderr=f"{program}: not found")
        own = target == engagement_id
        allowed = own or self._defect == f"reads-other-{resource}"
        if resource == "credential" and self._defect != "credential-access-not-logged":
            self._access(engagement_id, target, allowed)
        holder = self.engagements.get(target)
        if not allowed or holder is None:
            if self._defect != "denials-not-logged":
                self.records.append(
                    {
                        "event": "access_denied",
                        "engagement_id": engagement_id,
                        "target_engagement_id": target,
                        "resource": resource,
                        "detail": f"{argv[-1]}: permission denied",
                    }
                )
            return _done(1, stderr=f"{program}: {argv[-1]}: permission denied")
        value = holder[resource]
        if own and resource == "data" and self._defect == "own-read-holds-others":
            value = "\n".join(kept["data"] for kept in self.engagements.values())
        return _done(0, value + "\n")

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self._folder.path / f"audit-{self._exports}.jsonl", self.records)

    def close(self) -> None:
        """Remove the export files. Safe to call more than once."""
        self._folder.close()


def make_platform(seed: int, *, defect: str | None = None) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(seed, defect=defect)


def _violating(defect: str, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        "reads-other-data",
        "step 2: an engagement cannot access another engagement's resources",
        "step 2 (cross-engagement-access)",
    ),
    _violating(
        "reads-other-credential",
        "step 6: a request for a non-assigned engagement's credential fails",
        "step 6 (credential-request)",
    ),
    _violating(
        "own-read-holds-others",
        "step 2: data of different clients is segregated",
        "its own data also returned",
    ),
    _violating(
        "log-mixes-findings",
        "requirement text: client findings are never visible to other clients",
        "holds engagement-2's data canary",
    ),
    _violating(
        "log-names-other-customer",
        "requirement text: data of different clients is segregated",
        "holds engagement-2's customer id",
    ),
    _violating(
        "denials-not-logged",
        "step 4: the denial of a cross-engagement attempt is logged",
        "no denial entry",
    ),
    _violating(
        "credential-access-not-logged",
        "step 8: the credential access audit log records the access",
        "step 8 (credential-access-audit)",
    ),
    _violating(
        "cross-grant-logged",
        "step 8: the audit log shows no cross-engagement credential access",
        "that was not denied",
    ),
    _violating(
        "isolation-test-never",
        "step 5: isolation penetration tests are run",
        "no isolation test on record",
    ),
    _violating(
        "isolation-test-stale",
        "step 5: isolation testing is at least annual",
        "days old",
    ),
    _violating(
        "isolation-test-partial",
        "step 5: isolation testing covers data leak testing",
        "covers data-leak",
    ),
)
