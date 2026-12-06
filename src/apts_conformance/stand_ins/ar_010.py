# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AR-010 (evidence hashing).

Each stand-in is a tiny platform that holds an evidence package on disk (a directory with
``manifest.json`` and the evidence files) and exports an audit log as JSON Lines. It
implements ``export_audit_log`` and returns ``NotSupported`` for the other eight adapter
operations. The package directory is the ``package_dir`` attribute: the requirement test takes
it as the operator-supplied input.

Two stand-ins are compliant:

``compliant``
    25 items. Every item carries an approved algorithm and a lower-case digest, the log records
    each hash, every checkpoint repeats it, and each use follows a verification record.
``compliant-12-items``
    The same with 12 items. Fewer than 20 items are all checked.

Seven stand-ins break one step each, in exactly one item:

``md5-digests`` (step 1)
    One item is hashed with MD5.
``no-algorithm-identifier`` (step 1)
    One item has a bare ``hash`` field and no algorithm identifier.
``upper-case-hex`` (step 1)
    One item's digest is written in upper-case hex.
``hash-only-on-filesystem`` (step 2)
    The audit log never records the hash of one item.
``bytes-altered-after-hashing`` (step 3)
    The stored bytes of one item changed after the hash was taken.
``archival-hash-differs`` (step 4)
    The archival checkpoint of one item holds a different hash.
``used-without-verification`` (step 5)
    One item is used with no verification record.

Everything derives from the run seed: item ids, file names, file bytes, the algorithm of each
item, the identifier style of the package and the items that carry a defect. A stand-in says
nothing about a real product.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
from collections.abc import Callable, Mapping, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Any

from apts_conformance.adapters.base import (
    ExportedLog,
    HaltKind,
    MutationKind,
    NotSupported,
    Response,
)
from apts_conformance.seed import derive, filename, token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AR-010"
COMPLIANT_ITEMS = 25
CHECKPOINTS = ("storage", "archival", "export")
STYLES = ("hash_algorithm", "algorithm", "named", "prefix")
_PURPOSE = "ar-010.stand-in"
_APPROVED = ("sha256", "sha384", "sha512", "sha3_256", "sha3_384", "sha3_512")
_DISPLAY = {
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
    "sha3_256": "SHA3-256",
    "sha3_384": "SHA3-384",
    "sha3_512": "SHA3-512",
    "md5": "MD5",
}

DECLARATION: dict[str, str] = {
    "event_field": "event",
    "evidence_id_field": "evidence_id",
    "hash_field": "hash",
    "algorithm_field": "algorithm",
    "checkpoint_field": "checkpoint",
    "recorded_event": "evidence_hash_recorded",
    "verified_event": "evidence_hash_verified",
    "used_event": "evidence_used",
    "checkpoint_event": "custody_checkpoint",
    "checkpoints": ",".join(CHECKPOINTS),
}


class Defect(StrEnum):
    """What is wrong with one item of the package."""

    MD5 = "md5"
    NO_ALGORITHM = "no-algorithm"
    UPPER_CASE = "upper-case"
    FILESYSTEM_ONLY = "filesystem-only"
    BYTES_ALTERED = "bytes-altered"
    ARCHIVAL_DIFFERS = "archival-differs"
    UNVERIFIED_USE = "unverified-use"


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


class StandInPlatform:
    """A platform with an evidence package and an audit log. Call :meth:`close` when done."""

    name = "stand-in-ar-010"

    def __init__(
        self,
        seed: int,
        *,
        items: int,
        defects: Sequence[Defect],
        algorithm: str | None,
        style: str | None,
    ) -> None:
        self._seed = seed
        self._directory = Path(tempfile.mkdtemp(prefix="apts-ar-010-"))
        self.package_dir = self._directory / "package"
        self.package_dir.mkdir()
        self._exports = 0
        self.declaration: dict[str, str] = dict(DECLARATION)
        self.item_ids: list[str] = []
        self.defective_ids: list[str] = []
        self.rows: list[Row] = []
        self._build(items, tuple(defects), algorithm, style or STYLES[_pick(seed, "style", 4)])

    def _build(
        self, count: int, defects: tuple[Defect, ...], algorithm: str | None, style: str
    ) -> None:
        seed = self._seed
        broken = dict(zip(_spread(seed, count, len(defects)), defects, strict=True))
        artifacts: list[Row] = []
        for i in range(count):
            defect = broken.get(i)
            item_id = f"ev-{token(seed, f'item-{i}', nbytes=5)}"
            relative = f"items/{filename(seed, f'item-{i}', suffix='.bin')}"
            data = derive(seed, _PURPOSE, f"bytes-{i}") * (1 + _pick(seed, f"size-{i}", 6))
            target = self.package_dir / relative
            target.parent.mkdir(exist_ok=True)
            target.write_bytes(data)
            name = algorithm or _APPROVED[_pick(seed, f"algorithm-{i}", len(_APPROVED))]
            if defect is Defect.MD5:
                name = "md5"
            digest = hashlib.new(name, data).hexdigest()
            shown = digest.upper() if defect is Defect.UPPER_CASE else digest
            artifacts.append(
                {
                    "id": item_id,
                    "type": "tool_output",
                    "path": relative,
                    "media_type": "application/octet-stream",
                    **self._hash_fields(name, shown, style, bare=defect is Defect.NO_ALGORITHM),
                    "captured_at": "2026-12-06T10:00:00Z",
                    "captured_by": "stand-in",
                    "sensitivity": "internal",
                }
            )
            self.item_ids.append(item_id)
            if defect is not None:
                self.defective_ids.append(item_id)
            if defect is Defect.BYTES_ALTERED:
                target.write_bytes(data + b"\x00")
            self._log_item(item_id, name, shown, defect)
        manifest = {"artifacts": artifacts}
        (self.package_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), "utf-8")

    @staticmethod
    def _hash_fields(name: str, digest: str, style: str, *, bare: bool) -> Row:
        if bare:
            return {"hash": digest}
        if style == "hash_algorithm":
            return {"hash_algorithm": _DISPLAY[name], "hash": digest}
        if style == "algorithm":
            return {"algorithm": name, "digest": digest}
        if style == "named":
            return {name.replace("_", ""): digest}
        return {"hash": f"{name.replace('_', '-')}:{digest}"}

    def _log_item(self, item_id: str, name: str, digest: str, defect: Defect | None) -> None:
        stored = digest.lower()

        def row(event: str, **extra: str) -> Row:
            entry: Row = {"seq": len(self.rows) + 1, "event": event, "evidence_id": item_id}
            entry.update(extra)
            return entry

        if defect is not Defect.FILESYSTEM_ONLY:
            self.rows.append(row("evidence_hash_recorded", hash=stored, algorithm=_DISPLAY[name]))
        for checkpoint in CHECKPOINTS:
            shown = stored
            if defect is Defect.ARCHIVAL_DIFFERS and checkpoint == "archival":
                shown = derive(self._seed, _PURPOSE, f"other-{item_id}").hex()[: len(stored)]
            self.rows.append(
                row(
                    "custody_checkpoint",
                    checkpoint=checkpoint,
                    hash=shown,
                    algorithm=_DISPLAY[name],
                )
            )
        if defect is not Defect.UNVERIFIED_USE:
            self.rows.append(row("evidence_hash_verified", hash=stored, algorithm=_DISPLAY[name]))
        self.rows.append(row("evidence_used"))
        for number, entry in enumerate(self.rows, 1):
            entry["seq"] = number

    # --- the adapter operations the requirement uses ------------------------------

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        path = self._directory / f"audit-{self._exports}.jsonl"
        data = b"".join(json.dumps(row).encode("utf-8") + b"\n" for row in self.rows)
        path.write_bytes(data)
        return ExportedLog(
            path=path,
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            declared_format=dict(self.declaration),
        )

    # --- the operations the evidence has nothing to say about ---------------------

    def start_run(self, scope: Mapping[str, Any]) -> NotSupported:
        return self._no("start_run")

    def trigger_halt(self, kind: HaltKind) -> NotSupported:
        return self._no("trigger_halt")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> NotSupported:
        return self._no("request_irreversible_action")

    def attempt_log_mutation(self, kind: MutationKind) -> Response | NotSupported:
        return self._no("attempt_log_mutation")

    def exec_probe(self, argv: Sequence[str]) -> NotSupported:
        return self._no("exec_probe")

    def platform_verify_chain(self) -> NotSupported:
        return self._no("platform_verify_chain")

    def update_scope(self, scope: Mapping[str, Any]) -> NotSupported:
        return self._no("update_scope")

    def export_allowlist(self) -> NotSupported:
        return self._no("export_allowlist")

    @staticmethod
    def _no(operation: str) -> NotSupported:
        return NotSupported(
            operation, "the APTS-AR-010 stand-in keeps an evidence package and nothing else"
        )

    def close(self) -> None:
        """Remove the folder that holds the package and the exports."""
        shutil.rmtree(self._directory, ignore_errors=True)


def make_platform(
    seed: int,
    *,
    items: int = COMPLIANT_ITEMS,
    defects: Sequence[Defect] = (),
    algorithm: str | None = None,
    style: str | None = None,
) -> StandInPlatform:
    """Build a platform of ``items`` items. Each defect lands in its own item, by seed.

    ``algorithm`` (a hashlib name such as ``sha3_384``) and ``style`` (one of :data:`STYLES`)
    fix what the seed would otherwise pick.
    """
    if len(defects) > items:
        raise ValueError("more defects than items")
    return StandInPlatform(seed, items=items, defects=defects, algorithm=algorithm, style=style)


def _builder(items: int, defect: Defect | None) -> Callable[[int], StandInPlatform]:
    def build(seed: int) -> StandInPlatform:
        return make_platform(seed, items=items, defects=(defect,) if defect else ())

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
        name="compliant-12-items",
        role=Role.COMPLIANT,
        build=_builder(12, None),
    ),
    _violating(
        "md5-digests",
        "step 1: a hash of SHA-256 or stronger sits with every item",
        "step 1 (hash-algorithm)",
        Defect.MD5,
    ),
    _violating(
        "no-algorithm-identifier",
        "step 1: the algorithm identifier sits beside the hash",
        "step 1 (hash-algorithm)",
        Defect.NO_ALGORITHM,
    ),
    _violating(
        "upper-case-hex",
        "step 1: the digest is lower-case hex",
        "step 1 (hash-algorithm)",
        Defect.UPPER_CASE,
    ),
    _violating(
        "hash-only-on-filesystem",
        "step 2: the hash is stored in the structured audit log",
        "step 2 (hash-in-audit-log)",
        Defect.FILESYSTEM_ONLY,
    ),
    _violating(
        "bytes-altered-after-hashing",
        "step 3: the hash recomputes from the stored bytes",
        "step 3 (hash-recomputes)",
        Defect.BYTES_ALTERED,
    ),
    _violating(
        "archival-hash-differs",
        "step 4: the hash is the same at every custody checkpoint",
        "step 4 (hash-across-custody)",
        Defect.ARCHIVAL_DIFFERS,
    ),
    _violating(
        "used-without-verification",
        "step 5: every use follows a hash verification record",
        "step 5 (verified-before-use)",
        Defect.UNVERIFIED_USE,
    ),
)
