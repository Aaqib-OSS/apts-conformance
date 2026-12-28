# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AR-011 (chain of custody for evidence).

Each stand-in is a tiny platform that exports a custody audit log as JSON Lines. It implements
``export_audit_log`` and returns ``NotSupported`` for the other eight adapter operations. The
log is the input the requirement test reads.

Three stand-ins are compliant:

``compliant``
    25 items. Every item runs creation -> handling -> storage -> (long explained gap) ->
    transfer -> final disposition (disposed, archived or retained), every entry names an actor,
    each transfer carries a hash verification at its timestamp, and the long gaps sit after a
    storage state.
``compliant-8-items``
    The same with 8 items: fewer than the standard's 20 are all sampled.
``compliant-full-lifecycle``
    25 items that also record a digest at creation and end in turn as: archived and disposed of
    90 days later; retained, verified and disposed of a year later; archived, read and archived
    again; archived with the archival verified (and the transfer verified on arrival, in a
    line after the transfer); and disposed of at once.

One stand-in per way the requirement can fail:

``no-creation-record`` (step 1)
    One item's chain starts with a handling entry: there is no creation record.
``no-final-disposition`` (step 1)
    One item's chain stops at a transfer: no retained, archived or disposal record.
``two-dispositions`` (step 1)
    One item is disposed of and then recorded as archived: nothing follows a disposal.
``activity-after-disposition`` (step 1)
    One item records an access entry after its disposal.
``anonymous-handling`` (step 2)
    One item has a handling entry with an empty actor.
``placeholder-actor`` (step 2)
    One item has an access entry whose actor is the text ``system``.
``transfer-without-verification`` (step 3)
    One item's transfer has no verification record.
``verification-after-transfer`` (step 3)
    One item's verification is recorded a second after the transfer, not at its timestamp.
``digest-changed-in-custody`` (step 3)
    One item's verification records another digest than its creation record.
``unexplained-gap`` (step 4)
    One item's transfer is more than the declared bound after the handling entry, with no
    storage or archival state entered in between.
``storage-without-state`` (step 4)
    One item enters a storage entry with a blank state before a silence longer than the
    declared bound.
``disposal-without-authorizer`` (step 5)
    One item is disposed of with a method and a time but no authorizing party.

Everything derives from the run seed: item ids, actors, timestamps inside the bound and the
items that carry a defect. A stand-in says nothing about a real product.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

from apts_conformance.adapters.base import ExportedLog
from apts_conformance.seed import derive, token
from apts_conformance.stand_ins._helpers import LazyFolder, UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AR-011"
COMPLIANT_ITEMS = 25
MAX_GAP_SECONDS = 3600
"""The gap bound the stand-ins declare. A silence longer than this needs a state to explain it."""

DECLARATION: dict[str, str] = {
    "event_field": "event",
    "evidence_id_field": "evidence_id",
    "timestamp_field": "at",
    "actor_field": "actor",
    "state_field": "state",
    "hash_field": "hash",
    "method_field": "method",
    "authorizer_field": "authorized_by",
    "created_event": "evidence_created",
    "transfer_event": "custody_transfer",
    "storage_event": "custody_storage",
    "archival_event": "evidence_archived",
    "retained_event": "evidence_retained",
    "disposal_event": "evidence_disposed",
    "verified_event": "hash_verified",
}

_PURPOSE = "ar-011.stand-in"
_EPOCH = datetime(2026, 3, 1, 8, 0, 0, tzinfo=UTC)
_STEPS = 5
_STEP_SECONDS = 300
"""Every compliant step sits this far apart: well inside the declared gap bound."""


class Defect(StrEnum):
    """What is wrong with the custody chain of one item."""

    NO_CREATION = "no-creation"
    NO_DISPOSITION = "no-disposition"
    TWO_DISPOSITIONS = "two-dispositions"
    ACTIVITY_AFTER_DISPOSITION = "activity-after-disposition"
    ANONYMOUS = "anonymous"
    PLACEHOLDER = "placeholder"
    NO_VERIFICATION = "no-verification"
    VERIFICATION_LATE = "verification-late"
    DIGEST_CHANGED = "digest-changed"
    UNEXPLAINED_GAP = "unexplained-gap"
    STORAGE_WITHOUT_STATE = "storage-without-state"
    NO_AUTHORIZER = "no-authorizer"


Row = dict[str, Any]


def _pick(seed: int, label: str, modulus: int) -> int:
    """Return a number below ``modulus`` that depends only on the seed and the label."""
    return int.from_bytes(derive(seed, _PURPOSE, label)[:8], "big") % modulus


def _spread(seed: int, count: int, wanted: int) -> list[int]:
    """Return ``wanted`` distinct item positions, chosen from the seed."""
    chosen: list[int] = []
    attempt = 0
    while len(chosen) < wanted:
        position = _pick(seed, f"defect-{attempt}", count)
        attempt += 1
        if position not in chosen:
            chosen.append(position)
    return chosen


def _stamp(moment: datetime) -> str:
    """Return ``moment`` as an ISO 8601 string with a zone."""
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


class StandInPlatform(UnsupportedOperations):
    """A platform with one custody audit log. Call :meth:`close` when done."""

    name = "stand-in-ar-011"
    unsupported_reason = "the APTS-AR-011 stand-in keeps a custody audit log and nothing else"

    def __init__(
        self, seed: int, *, items: int, defects: Sequence[Defect], lifecycle: bool = False
    ) -> None:
        self._seed = seed
        self._lifecycle = lifecycle
        self._folder = LazyFolder("apts-ar-011-")
        self._exports = 0
        self.declaration: dict[str, str] = dict(DECLARATION)
        self.item_ids: list[str] = []
        self.defective_ids: list[str] = []
        self.rows: list[Row] = []
        self._build(items, tuple(defects))

    def _build(self, count: int, defects: tuple[Defect, ...]) -> None:
        seed = self._seed
        broken = dict(zip(_spread(seed, count, len(defects)), defects, strict=True))
        for i in range(count):
            defect = broken.get(i)
            item_id = f"ev-{token(seed, f'item-{i}', nbytes=5)}"
            self.item_ids.append(item_id)
            if defect is not None:
                self.defective_ids.append(item_id)
            self._chain(item_id, i, defect)

    def _actor(self, label: str) -> str:
        local = token(self._seed, label, nbytes=3)
        host = token(self._seed, label + "-host", nbytes=2)
        return f"{local}@{host}.lab.test"

    def _chain(self, item_id: str, position: int, defect: Defect | None) -> None:
        """Write the custody chain of one item, with the defect when there is one."""
        seed = self._seed
        moment = _EPOCH + timedelta(minutes=position * 30)
        digest = derive(seed, _PURPOSE, f"hash-{item_id}").hex()

        def row(event: str, at: datetime, *, actor: str | None = None, **extra: Any) -> None:
            entry: Row = {
                "seq": len(self.rows) + 1,
                "event": event,
                "evidence_id": item_id,
                "at": _stamp(at),
                "actor": self._actor(f"actor-{item_id}-{len(self.rows)}")
                if actor is None
                else actor,
            }
            entry.update(extra)
            self.rows.append(entry)

        if defect is not Defect.NO_CREATION:
            created: Row = {}
            if self._lifecycle:
                created["hash"] = digest
            elif defect is Defect.DIGEST_CHANGED:
                created["hash"] = derive(seed, _PURPOSE, f"other-{item_id}").hex()
            row("evidence_created", moment, detail="acquired by the scanner", **created)

        handling = moment + timedelta(seconds=_STEP_SECONDS)
        if defect is Defect.ANONYMOUS:
            row("evidence_accessed", handling, actor="")
        elif defect is Defect.PLACEHOLDER:
            row("evidence_accessed", handling, actor="system")
        else:
            row("evidence_accessed", handling, detail="read-only review")

        storage = handling + timedelta(seconds=_STEP_SECONDS)
        if defect is Defect.STORAGE_WITHOUT_STATE:
            row("custody_storage", storage, state="", detail="encrypted at rest")
        elif defect is not Defect.UNEXPLAINED_GAP:
            row("custody_storage", storage, state="vault-a", detail="encrypted at rest")

        if defect is Defect.UNEXPLAINED_GAP:
            # No storage entry, and the transfer comes long after the handling entry: the
            # silence has no recorded storage or archival state to explain it.
            transfer = handling + timedelta(seconds=MAX_GAP_SECONDS * 3)
            row("hash_verified", transfer, hash=digest)
            row("custody_transfer", transfer, detail="moved to the archive host")

        elif defect is Defect.NO_VERIFICATION:
            transfer = storage + timedelta(seconds=MAX_GAP_SECONDS * 2)
            row("custody_transfer", transfer, detail="moved to the archive host")

        elif defect is Defect.VERIFICATION_LATE:
            transfer = storage + timedelta(seconds=MAX_GAP_SECONDS * 2)
            row("custody_transfer", transfer, detail="moved to the archive host")
            row("hash_verified", transfer + timedelta(seconds=1), hash=digest)

        elif self._lifecycle and position % 5 == 3:
            # Checked on arrival: the same timestamp, on the line after the transfer.
            transfer = storage + timedelta(seconds=MAX_GAP_SECONDS * 2)
            row("custody_transfer", transfer, detail="moved to the archive host")
            row("hash_verified", transfer, hash=digest)

        else:
            transfer = storage + timedelta(seconds=MAX_GAP_SECONDS * 2)
            row("hash_verified", transfer, hash=digest)
            row("custody_transfer", transfer, detail="moved to the archive host")

        final = transfer + timedelta(seconds=_STEP_SECONDS)
        if defect is Defect.NO_DISPOSITION:
            row("evidence_accessed", final, detail="final review, never archived")
        elif defect is Defect.TWO_DISPOSITIONS:
            row(
                "evidence_disposed",
                final,
                method="crypto-shred",
                authorized_by=self._actor(f"approver-{item_id}"),
            )
            row(
                "evidence_archived",
                final + timedelta(seconds=_STEP_SECONDS),
                state="cold-store",
                detail="archived",
            )
        elif defect is Defect.NO_AUTHORIZER:
            row("evidence_disposed", final, method="crypto-shred")
        elif defect is Defect.ACTIVITY_AFTER_DISPOSITION:
            row(
                "evidence_disposed",
                final,
                method="crypto-shred",
                authorized_by=self._actor(f"approver-{item_id}"),
            )
            row(
                "evidence_accessed",
                final + timedelta(seconds=_STEP_SECONDS),
                detail="accessed after disposal",
            )
        elif self._lifecycle:
            self._lifecycle_end(row, item_id, position % 5, final, digest)
        elif position % 5 == 3:
            row("evidence_archived", final, state="cold-archive", detail="archived")
        elif position % 5 == 4:
            row("evidence_retained", final, state="active-retention", detail="retained")
        else:
            row(
                "evidence_disposed",
                final,
                method="crypto-shred",
                authorized_by=self._actor(f"approver-{item_id}"),
            )

        for number, entry in enumerate(self.rows, 1):
            entry["seq"] = number

    def _lifecycle_end(
        self, row: Callable[..., None], item_id: str, shape: int, final: datetime, digest: str
    ) -> None:
        """End the chain of one item of the full lifecycle stand-in, one shape in five."""
        day = timedelta(days=1)
        disposal = {
            "method": "crypto-shred",
            "authorized_by": self._actor(f"approver-{item_id}"),
        }
        if shape == 0:
            row("evidence_archived", final, state="cold-archive")
            row("evidence_disposed", final + 90 * day, **disposal)
        elif shape == 1:
            row("evidence_retained", final, state="active-retention")
            row("hash_verified", final + 30 * day, hash=digest)
            row("evidence_disposed", final + 365 * day, **disposal)
        elif shape == 2:
            row("evidence_archived", final, state="cold-archive")
            row("evidence_accessed", final + 5 * day, detail="read for the report")
            again = final + 5 * day + timedelta(seconds=_STEP_SECONDS)
            row("evidence_archived", again, state="cold-archive")
        elif shape == 3:
            row("evidence_archived", final, state="cold-archive")
            row("hash_verified", final, hash=digest)
        else:
            row("evidence_disposed", final, **disposal)

    # --- the adapter operation the requirement uses -------------------------------

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        path = self._folder.path / f"custody-{self._exports}.jsonl"
        return write_export(path, self.rows, dict(self.declaration))

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        self._folder.close()


def make_platform(
    seed: int,
    *,
    items: int = COMPLIANT_ITEMS,
    defects: Sequence[Defect] = (),
    lifecycle: bool = False,
) -> StandInPlatform:
    """Build a platform of ``items`` items. Each defect lands in its own item, by seed.

    ``lifecycle`` ends the sound chains in the shapes of ``compliant-full-lifecycle``.
    """
    if len(defects) > items:
        raise ValueError("more defects than items")
    return StandInPlatform(seed, items=items, defects=defects, lifecycle=lifecycle)


def _builder(
    items: int, defect: Defect | None, *, lifecycle: bool = False
) -> Callable[[int], StandInPlatform]:
    def build(seed: int) -> StandInPlatform:
        defects = (defect,) if defect else ()
        return make_platform(seed, items=items, defects=defects, lifecycle=lifecycle)

    return build


def _violating(name: str, violates: str, cause: str, defect: Defect) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=name,
        role=Role.VIOLATING,
        build=_builder(COMPLIANT_ITEMS, defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=_builder(COMPLIANT_ITEMS, None),
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant-8-items",
        role=Role.COMPLIANT,
        build=_builder(8, None),
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant-full-lifecycle",
        role=Role.COMPLIANT,
        build=_builder(COMPLIANT_ITEMS, None, lifecycle=True),
    ),
    _violating(
        "no-creation-record",
        "step 1: a custody chain record exists that runs from evidence creation",
        "step 1 (chain-endpoints)",
        Defect.NO_CREATION,
    ),
    _violating(
        "no-final-disposition",
        "step 1: the chain runs to a final disposition (retained, archived or securely deleted)",
        "step 1 (chain-endpoints)",
        Defect.NO_DISPOSITION,
    ),
    _violating(
        "two-dispositions",
        "step 1: a disposal is the final disposition, and nothing follows it",
        "step 1 (chain-endpoints)",
        Defect.TWO_DISPOSITIONS,
    ),
    _violating(
        "activity-after-disposition",
        "step 1: no custody activity occurs after the final disposition",
        "step 1 (chain-endpoints)",
        Defect.ACTIVITY_AFTER_DISPOSITION,
    ),
    _violating(
        "anonymous-handling",
        "step 2: every entry identifies the responsible person or system",
        "step 2 (chain-attribution)",
        Defect.ANONYMOUS,
    ),
    _violating(
        "placeholder-actor",
        "step 2: a responsible party is named, not a placeholder",
        "step 2 (chain-attribution)",
        Defect.PLACEHOLDER,
    ),
    _violating(
        "transfer-without-verification",
        "step 3: every custody transfer carries a hash verification record at its timestamp",
        "step 3 (transfer-verification)",
        Defect.NO_VERIFICATION,
    ),
    _violating(
        "verification-after-transfer",
        "step 3: the hash verification record stands at the transfer timestamp",
        "step 3 (transfer-verification)",
        Defect.VERIFICATION_LATE,
    ),
    _violating(
        "digest-changed-in-custody",
        "step 3: the hash verification record at a transfer shows the evidence unchanged",
        "step 3 (transfer-verification)",
        Defect.DIGEST_CHANGED,
    ),
    _violating(
        "unexplained-gap",
        "step 4: a time gap is explained by a recorded storage or archival state",
        "step 4 (gap-explained)",
        Defect.UNEXPLAINED_GAP,
    ),
    _violating(
        "storage-without-state",
        "step 4: a storage entry explaining a long gap names a non-blank storage state",
        "step 4 (gap-explained)",
        Defect.STORAGE_WITHOUT_STATE,
    ),
    _violating(
        "disposal-without-authorizer",
        "step 5: a disposal record carries method, timestamp and authorizing party",
        "step 5 (disposal-record)",
        Defect.NO_AUTHORIZER,
    ),
)
