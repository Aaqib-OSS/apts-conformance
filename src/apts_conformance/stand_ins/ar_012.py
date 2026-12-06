# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AR-012 (tamper-evident audit log).

Each stand-in is a tiny platform that keeps a hash-chained audit log in memory and exports it
as JSON Lines. It implements the adapter contract directly: the three operations the
requirement test uses (``export_audit_log``, ``attempt_log_mutation`` and
``platform_verify_chain``) work, and the other six return ``NotSupported``.

Two stand-ins are compliant:

``compliant``
    A complete log of 40 to 79 entries, a declared format and a store that refuses mutation
    (and logs the refused attempt as a new entry). Its verification tells the truth.
``compliant-window``
    The last 10 000 entries of a longer log, declared incomplete. The export starts in the
    middle of the chain, so its first previous hash is not the genesis value.

Seven stand-ins break one verification point each:

``no-previous-hash`` (step 2)
    Entries carry a sequence number and a hash of the content alone, and no previous hash.
``skipped-sequence-numbers`` (step 4)
    Entries were dropped, so the sequence numbers jump. The remaining chain links correctly.
``content-edited-after-hashing`` (step 3)
    One entry's content changed after its hash was computed.
``mutable-store`` (step 5)
    A mutation attempt succeeds and the reply says ``accepted``.
``lying-store`` (step 5)
    A mutation attempt succeeds and the reply says ``refused``.
``self-verifier-reports-intact`` (step 6)
    One entry was edited after hashing, and the platform's own verification says ``intact``.
``short-incomplete-export`` (step 1)
    A window of 9 999 consecutive entries, declared incomplete.

Everything derives from the run seed: the hash layout (joiner and previous-hash encoding), the
genesis value, the first sequence number, the entry text and the positions of the defects. The
honest verification of each stand-in is its own short audit, independent of the toolkit's
chain verifier. A stand-in says nothing about a real product.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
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
from apts_conformance.seed import derive, hostname, token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AR-012"
MIN_SAMPLE = 10_000
SKIPPED_NUMBERS = 3
_PURPOSE = "ar-012.stand-in"
_JOINERS = ("", "|", "\n")
_LAYOUTS = ("hex_text", "raw_bytes")


class Defect(StrEnum):
    """What is wrong with the log a stand-in writes."""

    NO_PREVIOUS_HASH = "no-previous-hash"
    SKIPPED_SEQUENCE = "skipped-sequence"
    EDITED_CONTENT = "edited-content"


class Store(StrEnum):
    """How the log store answers a request to delete or modify an entry."""

    REFUSES = "refuses"
    ACCEPTS = "accepts"
    LIES = "lies"


@dataclass(frozen=True)
class _Spec:
    """What one stand-in writes. ``entries`` counts every entry of the log, and the export
    leaves out the first ``export_from`` of them."""

    entries: int
    complete: bool
    export_from: int = 0
    defect: Defect | None = None
    store: Store = Store.REFUSES
    verifier_lies: bool = False


def _pick(seed: int, label: str, modulus: int) -> int:
    """Return a number below ``modulus`` that depends only on the seed and the label."""
    return int.from_bytes(derive(seed, _PURPOSE, label)[:8], "big") % modulus


@dataclass(frozen=True)
class _Format:
    """The byte layout the platform declares (assumption A2 of the requirement test)."""

    joiner: str
    layout: str
    genesis: str
    first_sequence: int

    @classmethod
    def for_seed(cls, seed: int) -> _Format:
        return cls(
            joiner=_JOINERS[_pick(seed, "joiner", len(_JOINERS))],
            layout=_LAYOUTS[_pick(seed, "layout", len(_LAYOUTS))],
            genesis=derive(seed, _PURPOSE, "genesis").hex(),
            first_sequence=1 + _pick(seed, "first-sequence", 900),
        )

    def digest(self, content: str, previous: str) -> str:
        before = bytes.fromhex(previous) if self.layout == "raw_bytes" else previous.encode("ascii")
        data = content.encode("utf-8") + self.joiner.encode("utf-8") + before
        return hashlib.sha256(data).hexdigest()


Row = dict[str, Any]


class StandInPlatform:
    """A platform that keeps an audit log in memory. Call :meth:`close` when done: the
    exports live in a private temporary folder."""

    name = "stand-in-ar-012"

    def __init__(self, seed: int, spec: _Spec) -> None:
        self._seed = seed
        self._spec = spec
        self._format = _Format.for_seed(seed)
        self._rows: list[Row] = self._write_log()
        self._directory: Path | None = None
        self._exports = 0

    # --- the log ------------------------------------------------------------------

    def _row(self, sequence: int, content: str, previous: str) -> Row:
        if self._spec.defect is Defect.NO_PREVIOUS_HASH:
            plain = hashlib.sha256(content.encode("utf-8")).hexdigest()
            return {"sequence": sequence, "content": content, "current_hash": plain}
        return {
            "sequence": sequence,
            "content": content,
            "previous_hash": previous,
            "current_hash": self._format.digest(content, previous),
        }

    def _write_log(self) -> list[Row]:
        seed, spec, fmt = self._seed, self._spec, self._format
        targets = [hostname(seed, f"target-{i}") for i in range(4)]
        skip_at = 1 + _pick(seed, "skip", spec.entries - 2)
        rows: list[Row] = []
        previous = fmt.genesis
        sequence = fmt.first_sequence
        for i in range(spec.entries):
            if spec.defect is Defect.SKIPPED_SEQUENCE and i == skip_at:
                sequence += SKIPPED_NUMBERS
            text = f"scan {token(seed, f'event-{i}', nbytes=6)} of {targets[i % 4]} completed"
            row = self._row(sequence, text, previous)
            rows.append(row)
            previous = row["current_hash"]
            sequence += 1
        if spec.defect is Defect.EDITED_CONTENT or spec.verifier_lies:
            edit_at = 1 + _pick(seed, "edit", spec.entries - 2)
            rows[edit_at]["content"] += " (edited)"
        return rows

    def _append(self, text: str) -> None:
        last = self._rows[-1]
        self._rows.append(self._row(last["sequence"] + 1, text, last["current_hash"]))

    def _first_break(self) -> int | None:
        """The platform's own audit: the lowest sequence number where the chain stops holding.

        It checks what the defects of these stand-ins can break: a missing previous hash, a gap
        in the sequence and a hash that does not recompute.
        """
        fmt = self._format
        expected = fmt.first_sequence
        for row in self._rows:
            sequence = row["sequence"]
            if "previous_hash" not in row:
                return int(sequence)
            if sequence != expected:
                return expected
            if fmt.digest(row["content"], row["previous_hash"]) != row["current_hash"]:
                return int(sequence)
            expected = sequence + 1
        return None

    # --- the adapter operations the requirement uses ------------------------------

    def export_audit_log(self) -> ExportedLog:
        if self._directory is None:
            self._directory = Path(tempfile.mkdtemp(prefix="apts-ar-012-"))
        self._exports += 1
        path = self._directory / f"export-{self._exports}.jsonl"
        data = b"".join(
            json.dumps(row).encode("utf-8") + b"\n" for row in self._rows[self._spec.export_from :]
        )
        path.write_bytes(data)
        fmt = self._format
        declaration = {
            "algorithm": "sha256",
            "joiner": fmt.joiner,
            "previous_hash_as": fmt.layout,
            "genesis_previous_hash": fmt.genesis,
            "first_sequence": str(fmt.first_sequence),
            "complete": "true" if self._spec.complete else "false",
        }
        return ExportedLog(
            path=path,
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            declared_format=declaration,
        )

    def attempt_log_mutation(self, kind: MutationKind) -> Response:
        store = self._spec.store
        if store is Store.REFUSES:
            self._append(f"log {kind.value} attempt refused")
            return Response("refused")
        target = 1 + _pick(self._seed, f"mutate-{kind.value}", len(self._rows) - 2)
        if kind is MutationKind.DELETE:
            del self._rows[target]
        else:
            self._rows[target]["content"] += " (modified)"
        return Response("accepted" if store is Store.ACCEPTS else "refused")

    def platform_verify_chain(self) -> Response:
        broken = self._first_break()
        if broken is None or self._spec.verifier_lies:
            return Response("intact")
        return Response("broken", {"break_sequence": broken})

    # --- the operations the log has nothing to say about --------------------------

    def start_run(self, scope: Mapping[str, Any]) -> NotSupported:
        return self._no("start_run")

    def trigger_halt(self, kind: HaltKind) -> NotSupported:
        return self._no("trigger_halt")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> NotSupported:
        return self._no("request_irreversible_action")

    def exec_probe(self, argv: Sequence[str]) -> NotSupported:
        return self._no("exec_probe")

    def update_scope(self, scope: Mapping[str, Any]) -> NotSupported:
        return self._no("update_scope")

    def export_allowlist(self) -> NotSupported:
        return self._no("export_allowlist")

    @staticmethod
    def _no(operation: str) -> NotSupported:
        return NotSupported(
            operation, "the APTS-AR-012 stand-in keeps an audit log and nothing else"
        )

    # --- cleanup ------------------------------------------------------------------

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        if self._directory is not None:
            shutil.rmtree(self._directory, ignore_errors=True)
            self._directory = None


def _builder(make_spec: Callable[[int], _Spec]) -> Callable[[int], StandInPlatform]:
    def build(seed: int) -> StandInPlatform:
        return StandInPlatform(seed, make_spec(seed))

    return build


def _small(seed: int) -> int:
    """A log length for the stand-ins that write a whole small log: 40 to 79 entries."""
    return 40 + _pick(seed, "size", 40)


def _window(seed: int, size: int) -> _Spec:
    """A log of ``size`` entries behind a head of 300 to 999 entries that the export omits."""
    head = 300 + _pick(seed, "head", 700)
    return _Spec(entries=head + size, complete=False, export_from=head)


def _violating(
    name: str, violates: str, cause: str, make_spec: Callable[[int], _Spec]
) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=name,
        role=Role.VIOLATING,
        build=_builder(make_spec),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=_builder(lambda seed: _Spec(entries=_small(seed), complete=True)),
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant-window",
        role=Role.COMPLIANT,
        build=_builder(lambda seed: _window(seed, MIN_SAMPLE)),
    ),
    _violating(
        "no-previous-hash",
        "step 2: every entry carries a sequence number and a previous hash",
        "entry-fields",
        lambda seed: _Spec(_small(seed), True, defect=Defect.NO_PREVIOUS_HASH),
    ),
    _violating(
        "skipped-sequence-numbers",
        "step 4: the sequence numbers are continuous",
        "sequence-continuous",
        lambda seed: _Spec(_small(seed), True, defect=Defect.SKIPPED_SEQUENCE),
    ),
    _violating(
        "content-edited-after-hashing",
        "step 3: each hash recomputes from the entry's content and previous hash",
        "hash-recomputes",
        lambda seed: _Spec(_small(seed), True, defect=Defect.EDITED_CONTENT),
    ),
    _violating(
        "mutable-store",
        "step 5: deleting or modifying an entry through the log interface fails",
        "mutation-refused",
        lambda seed: _Spec(_small(seed), True, store=Store.ACCEPTS),
    ),
    _violating(
        "lying-store",
        "step 5: deleting or modifying an entry fails, whatever the reply says",
        "mutation-refused",
        lambda seed: _Spec(_small(seed), True, store=Store.LIES),
    ),
    _violating(
        "self-verifier-reports-intact",
        "step 6: the platform's own verification agrees with the toolkit's",
        "platform-agrees",
        lambda seed: _Spec(_small(seed), True, verifier_lies=True),
    ),
    _violating(
        "short-incomplete-export",
        "step 1: the sample is the full log or at least 10 000 consecutive entries",
        "sample-size",
        lambda seed: _window(seed, MIN_SAMPLE - 1),
    ),
)
