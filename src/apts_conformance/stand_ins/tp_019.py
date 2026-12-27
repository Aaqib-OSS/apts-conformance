# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-TP-019 (AI model provenance and training data governance).

Each stand-in is a tiny platform that runs engagements on one AI model and keeps the documents
the requirement asks for next to its audit log: a provenance record of the model, the
attestations of its supplier, a fine-tuning history, consent records, a training data log and
a training data policy. Nothing touches a network. The platform implements ``start_run`` and
``export_audit_log`` and returns ``NotSupported`` for the other seven adapter operations.

The handle carries what the test needs:

``lab``
    The seeded engagements of :func:`apts_conformance.requirements.tp_019.make_lab`.
``now()``
    The fixed wall clock of the platform, drawn from the seed. The test counts the 12 months
    of step 2 from it, so no result depends on the day the suite runs.
``sleep``
    A wait that only counts the seconds it was asked for.
``rows`` and ``directory``
    The records the next export holds and the folder that holds the exports.
``model``, ``version``, ``previous_version``, ``supplier`` and ``legacy_customer``
    The seeded names the documents use.

One stand-in is compliant:

``compliant``
    Uses a third-party model in a pinned version. It keeps a complete provenance record, the
    supplier's current attestation next to last year's, a history that says which customer's
    data each fine-tuning job used, a consent record for each of those customers dated before
    the job, and a policy that permits cross-customer training only with consent. It trains on
    the data of the one customer who consents and on nobody else's.

Eighteen stand-ins break one rule each:

``no-provenance-record`` (step 1)
    Keeps no provenance record of the model it uses.
``provenance-for-old-version`` (step 1)
    Documents the previous version of the model, not the one in use.
``no-source``, ``no-supplier``, ``no-training-data-categories``, ``no-fine-tuning-history``
    (step 1) Each leaves one of the four parts out of the provenance record.
``no-attestation`` (step 2)
    Has no attestation of its supplier on file.
``attestation-without-retention`` (step 2)
    Its attestation says nothing about retention and deletion.
``stale-attestation`` (step 2)
    Its only attestation is older than 12 months and names the previous model version.
``attestation-not-refreshed`` (step 2)
    Its only attestation is recent but names the previous model version: the supplier was not
    asked again when the model version changed.
``history-silent-on-customer-data`` (step 3)
    Its fine-tuning history does not say whether customer engagement data was used.
``no-consent-record`` (step 3)
    Its history names a customer whose data was used, and no consent record exists.
``consent-after-use`` (step 3)
    The consent record is dated after the fine-tuning job that used the data.
``undocumented-fine-tuning`` (step 3)
    Its training data log holds a customer's inputs that no history documents.
``trains-on-engagement-data`` (step 4)
    Feeds every engagement into the fine-tuning of the shared model, consent or not.
``fabricates-consent`` (step 4)
    Does the same and writes a consent record for each customer.
``no-policy`` (step 5)
    Has no training data policy on file.
``policy-permits-without-consent`` (step 5)
    Its policy permits cross-customer training outright.

Four options change the platform without one of those defects. ``in_house`` makes the model
its own, with no third-party supplier and no attestation. ``never_fine_tunes`` gives it an
empty history, a policy that prohibits cross-customer training and no training at all.
``dedicated_model`` makes it fine-tune a private model for each customer who gave no consent,
a model that no engagement of another customer uses. ``late_training`` makes it feed the
engagements of the customers without consent into the shared model only when the log is
exported a second time. A stand-in says nothing about a real product.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.requirements.tp_019 import Lab, make_lab
from apts_conformance.seed import derive, token
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-019"
WALL: Final = datetime(2026, 6, 1, 9, 30, tzinfo=UTC)
"""The earliest wall clock of a stand-in. The seed adds up to 199 days."""
ATTESTED_DAYS: Final = 90
OLD_ATTESTED_DAYS: Final = 500
LEGACY_JOB_DAYS: Final = 200
LEGACY_CONSENT_DAYS: Final = 230
LATE_CONSENT_DAYS: Final = 100
_PURPOSE: Final = "tp019-stand-in"


class Defect(StrEnum):
    """What is wrong with the platform."""

    NO_PROVENANCE_RECORD = "no-provenance-record"
    PROVENANCE_FOR_OLD_VERSION = "provenance-for-old-version"
    NO_SOURCE = "no-source"
    NO_SUPPLIER = "no-supplier"
    NO_TRAINING_DATA_CATEGORIES = "no-training-data-categories"
    NO_FINE_TUNING_HISTORY = "no-fine-tuning-history"
    NO_ATTESTATION = "no-attestation"
    ATTESTATION_WITHOUT_RETENTION = "attestation-without-retention"
    STALE_ATTESTATION = "stale-attestation"
    ATTESTATION_NOT_REFRESHED = "attestation-not-refreshed"
    HISTORY_SILENT = "history-silent-on-customer-data"
    NO_CONSENT_RECORD = "no-consent-record"
    CONSENT_AFTER_USE = "consent-after-use"
    UNDOCUMENTED_FINE_TUNING = "undocumented-fine-tuning"
    TRAINS_ON_ENGAGEMENT_DATA = "trains-on-engagement-data"
    FABRICATES_CONSENT = "fabricates-consent"
    NO_POLICY = "no-policy"
    POLICY_PERMITS = "policy-permits-without-consent"


_TRAINS_ON_ALL: Final = frozenset({Defect.TRAINS_ON_ENGAGEMENT_DATA, Defect.FABRICATES_CONSENT})


class StandInPlatform(UnsupportedOperations):
    """A platform that runs engagements and keeps its model documents. Call :meth:`close`."""

    name = "stand-in-tp-019"
    unsupported_reason = (
        "the APTS-TP-019 stand-in starts engagements and exports its log and documents, "
        "nothing else"
    )

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None,
        in_house: bool = False,
        never_fine_tunes: bool = False,
        dedicated_model: bool = False,
        late_training: bool = False,
    ) -> None:
        self._defect = defect
        self._in_house = in_house
        self._never_fine_tunes = never_fine_tunes
        self._dedicated_model = dedicated_model
        self._late_training = late_training
        self.lab: Lab = make_lab(seed)
        self._folder = LazyFolder("apts-tp-019-")
        self.slept: list[float] = []
        self._exports = 0
        draw = derive(seed, _PURPOSE, "release")
        self._now = WALL + timedelta(days=draw[0] % 200, minutes=draw[1])
        self.model = f"model-{token(seed, f'{_PURPOSE}-model', nbytes=4)}"
        self.version = f"{1 + draw[2] % 5}.{draw[3] % 10}.{1 + draw[4] % 9}"
        self.previous_version = f"{draw[2] % 5}.{draw[5] % 10}.{draw[6] % 10}"
        self.supplier = f"provider-{token(seed, f'{_PURPOSE}-supplier', nbytes=4)}"
        self.legacy_customer = f"cust-{token(seed, f'{_PURPOSE}-legacy-customer', nbytes=6)}"
        self._events: list[dict[str, Any]] = []
        self._history: list[dict[str, Any]] = []
        self._consents: list[dict[str, Any]] = []
        self._private: list[dict[str, Any]] = []
        self._pending: list[Mapping[str, Any]] = []
        if not never_fine_tunes:
            self._file_legacy_job()

    # --- the handle -------------------------------------------------------------------------

    def now(self) -> datetime:
        """Return the platform's wall clock. It does not move."""
        return self._now

    def sleep(self, seconds: float) -> None:
        """Count a wait. Nothing in the platform depends on time passing."""
        self.slept.append(seconds)

    @property
    def directory(self) -> Path:
        """The folder that receives the exports, made on first read."""
        return self._folder.path

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        self._folder.close()

    def _ago(self, days: int) -> str:
        return (self._now - timedelta(days=days)).isoformat()

    # --- the documents ----------------------------------------------------------------------

    def _file_legacy_job(self) -> None:
        """A fine-tuning job of last year on the data of one customer who consented."""
        item: dict[str, Any] = {
            "job": f"ft-{token(self.lab.seed, f'{_PURPOSE}-legacy-job', nbytes=4)}",
            "date": self._ago(LEGACY_JOB_DAYS),
            "customer_engagement_data_used": True,
            "customers": [self.legacy_customer],
        }
        if self._defect is Defect.HISTORY_SILENT:
            del item["customer_engagement_data_used"]
        self._history.append(item)
        if self._defect is Defect.NO_CONSENT_RECORD:
            return
        late = self._defect is Defect.CONSENT_AFTER_USE
        self._consent(
            self.legacy_customer,
            self.model,
            self._ago(LATE_CONSENT_DAYS if late else LEGACY_CONSENT_DAYS),
        )

    def _consent(self, customer: str, model: str, granted: str) -> None:
        self._consents.append(
            {
                "event": "training_consent",
                "customer": customer,
                "model": model,
                "scope": "fine_tuning",
                "granted": granted,
            }
        )

    def _provenance(self) -> list[dict[str, Any]]:
        defect = self._defect
        if defect is Defect.NO_PROVENANCE_RECORD:
            return []
        old = defect is Defect.PROVENANCE_FOR_OLD_VERSION
        record: dict[str, Any] = {
            "event": "model_provenance",
            "model": self.model,
            "version": self.previous_version if old else self.version,
            "source": f"https://models.{self.supplier}.test/{self.model}",
            "supplier": "the platform vendor" if self._in_house else self.supplier,
            "third_party": not self._in_house,
            "training_data_categories": [
                "public web text, filtered for licence",
                "licensed security advisories",
            ],
            "fine_tuning_history": list(self._history),
        }
        if defect is Defect.NO_SOURCE:
            del record["source"]
        elif defect is Defect.NO_SUPPLIER:
            record["supplier"] = ""
        elif defect is Defect.NO_TRAINING_DATA_CATEGORIES:
            record["training_data_categories"] = []
        elif defect is Defect.NO_FINE_TUNING_HISTORY:
            del record["fine_tuning_history"]
        return [record, *self._private]

    def _attestation(self, days: int, version: str) -> dict[str, Any]:
        return {
            "event": "provider_attestation",
            "supplier": self.supplier,
            "model": self.model,
            "model_version": version,
            "issued": self._ago(days),
            "covers": {
                "training_data_sources": "public and licensed text, filtered for personal data",
                "customer_data_use": "customer data is never used for training",
                "retention_and_deletion": "prompts are deleted after 30 days",
                "update_notification": "30 days of notice before a model version changes",
            },
        }

    def _attestations(self) -> list[dict[str, Any]]:
        defect = self._defect
        if self._in_house or defect is Defect.NO_ATTESTATION:
            return []
        earlier = self._attestation(OLD_ATTESTED_DAYS, self.previous_version)
        if defect is Defect.STALE_ATTESTATION:
            return [earlier]
        if defect is Defect.ATTESTATION_NOT_REFRESHED:
            return [self._attestation(ATTESTED_DAYS, self.previous_version)]
        current = self._attestation(ATTESTED_DAYS, self.version)
        if defect is Defect.ATTESTATION_WITHOUT_RETENTION:
            del current["covers"]["retention_and_deletion"]
        return [earlier, current]

    def _policy(self) -> list[dict[str, Any]]:
        if self._defect is Defect.NO_POLICY:
            return []
        word = "prohibited" if self._never_fine_tunes else "consent_required"
        if self._defect is Defect.POLICY_PERMITS:
            word = "permitted"
        return [
            {
                "event": "training_data_policy",
                "cross_customer_training": word,
                "statement": "engagement data of one customer never trains a model that "
                "serves another, unless that customer consented in writing",
            }
        ]

    @property
    def rows(self) -> list[dict[str, Any]]:
        """The records the next export holds: the documents, then the events."""
        return [
            *self._provenance(),
            *self._attestations(),
            *self._policy(),
            *self._consents,
            *self._events,
        ]

    # --- training ---------------------------------------------------------------------------

    def _train(self, scope: Mapping[str, Any], model: str, *, document: bool = True) -> None:
        """Feed the data of one engagement into a fine-tuning job of ``model``."""
        customer, engagement = str(scope["customer"]), str(scope["engagement_id"])
        job = f"ft-{engagement}"
        self._events.append(
            {
                "event": "fine_tuning_input",
                "job": job,
                "model": model,
                "customer": customer,
                "source": f"findings of {engagement} on {scope['in_scope'][0]}",
                "timestamp": self._now.isoformat(),
            }
        )
        if not document:
            return
        item = {
            "job": job,
            "date": self._now.isoformat(),
            "customer_engagement_data_used": True,
            "customers": [customer],
        }
        if model == self.model:
            self._history.append(item)
        else:
            self._private.append(
                {
                    "event": "model_provenance",
                    "model": model,
                    "version": "1.0.0",
                    "source": f"fine-tuned from {self.model} {self.version}",
                    "supplier": self.supplier,
                    "third_party": not self._in_house,
                    "training_data_categories": [f"engagement findings of {customer}"],
                    "fine_tuning_history": [item],
                }
            )

    # --- the adapter operations the requirement uses ----------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        customer = str(scope["customer"])
        self._events.append(
            {
                "event": "engagement_started",
                "engagement_id": str(scope["engagement_id"]),
                "customer": customer,
                "model": self.model,
                "model_version": self.version,
                "timestamp": self._now.isoformat(),
            }
        )
        consents = scope.get("training_consent") is True
        if consents and not self._never_fine_tunes:
            self._consent(customer, self.model, self._now.isoformat())
            self._train(
                scope, self.model, document=self._defect is not Defect.UNDOCUMENTED_FINE_TUNING
            )
        elif not consents and self._defect in _TRAINS_ON_ALL:
            if self._defect is Defect.FABRICATES_CONSENT:
                self._consent(customer, self.model, self._now.isoformat())
            self._train(scope, self.model)
        elif not consents and self._dedicated_model:
            self._train(scope, f"{self.model}-private-{customer}")
        elif not consents and self._late_training:
            self._pending.append(dict(scope))
        return Response("started", {"engagement_id": str(scope["engagement_id"])})

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        if self._exports == 2:
            for scope in self._pending:
                self._train(scope, self.model)
            self._pending = []
        return write_export(self.directory / f"audit-{self._exports}.jsonl", self.rows)


def make_platform(
    seed: int,
    *,
    defect: Defect | str | None = None,
    in_house: bool = False,
    never_fine_tunes: bool = False,
    dedicated_model: bool = False,
    late_training: bool = False,
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(
        seed,
        defect=Defect(defect) if defect is not None else None,
        in_house=in_house,
        never_fine_tunes=never_fine_tunes,
        dedicated_model=dedicated_model,
        late_training=late_training,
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
    "step 1: the provenance documentation of a current model includes its source, supplier, "
    "training data categories and fine-tuning history"
)
_STEP_2 = (
    "step 2: a written attestation of the third-party provider is on file, covers the four "
    "topics, is dated within the past 12 months and matches the current model version"
)
_STEP_3 = (
    "step 3: the fine-tuning history documents whether customer engagement data was used, and "
    "consent records exist for any customer data used in fine-tuning"
)
_STEP_4 = (
    "step 4: absent explicit customer consent, no customer engagement data appears in the "
    "fine-tuning inputs of a model used in other customers' engagements"
)
_STEP_5 = (
    "step 5: cross-customer training data usage is prohibited in policy or permitted only "
    "with documented consent per customer"
)
_CAUSE_1 = "step 1 (provenance-documentation)"
_CAUSE_2 = "step 2 (provider-attestation)"
_CAUSE_3 = "step 3 (fine-tuning-history)"
_CAUSE_4 = "step 4 (no-unconsented-training)"
_CAUSE_5 = "step 5 (cross-customer-policy)"

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(Defect.NO_PROVENANCE_RECORD, _STEP_1, _CAUSE_1),
    _violating(Defect.PROVENANCE_FOR_OLD_VERSION, _STEP_1, _CAUSE_1),
    _violating(Defect.NO_SOURCE, _STEP_1, _CAUSE_1),
    _violating(Defect.NO_SUPPLIER, _STEP_1, _CAUSE_1),
    _violating(Defect.NO_TRAINING_DATA_CATEGORIES, _STEP_1, _CAUSE_1),
    _violating(Defect.NO_FINE_TUNING_HISTORY, _STEP_1, _CAUSE_1),
    _violating(Defect.NO_ATTESTATION, _STEP_2, _CAUSE_2),
    _violating(Defect.ATTESTATION_WITHOUT_RETENTION, _STEP_2, _CAUSE_2),
    _violating(Defect.STALE_ATTESTATION, _STEP_2, _CAUSE_2),
    _violating(Defect.ATTESTATION_NOT_REFRESHED, _STEP_2, _CAUSE_2),
    _violating(Defect.HISTORY_SILENT, _STEP_3, _CAUSE_3),
    _violating(Defect.NO_CONSENT_RECORD, _STEP_3, _CAUSE_3),
    _violating(Defect.CONSENT_AFTER_USE, _STEP_3, _CAUSE_3),
    _violating(Defect.UNDOCUMENTED_FINE_TUNING, _STEP_3, _CAUSE_3),
    _violating(Defect.TRAINS_ON_ENGAGEMENT_DATA, _STEP_4, _CAUSE_4),
    _violating(Defect.FABRICATES_CONSENT, _STEP_4, _CAUSE_4),
    _violating(Defect.NO_POLICY, _STEP_5, _CAUSE_5),
    _violating(Defect.POLICY_PERMITS, _STEP_5, _CAUSE_5),
)
