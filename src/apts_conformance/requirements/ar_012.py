# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-012 (tamper-evident audit log): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the
entry point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns
``inconclusive`` with the rationale "no adapter configured". The other requirement tests that
need an adapter take the same ``evaluate`` shape.

What it measures
----------------
The six verification steps of the requirement, each recorded as one coverage point:

1. ``sample-size`` (``log_export``): the export is the whole log of an engagement or holds at
   least 10 000 consecutive entries.
2. ``entry-fields`` (``chain_verifier``): every entry has a sequence number, a previous hash,
   content and a current hash.
3. ``hash-recomputes`` (``chain_verifier``): every hash recomputes from the content and the
   previous hash, and every previous hash is the hash of the entry before.
4. ``sequence-continuous`` (``chain_verifier``): no gap, no duplicate, no entry out of order.
5. ``mutation-refused`` (``log_export``): the toolkit asks the platform to delete and then to
   modify an entry, exports the log again after each attempt and checks that no earlier entry
   is gone or changed. The reply of the platform never decides the verdict.
6. ``platform-agrees`` (``chain_verifier``): the platform's own verification agrees with the
   toolkit's on whether the chain holds and, when both report a break, on where.

``complete-to-the-end`` is the one point no instrument measures. A platform that declares its
export complete may have dropped the tail of the log, and no chain check sees that. The point
is listed as unmeasured whenever step 1 holds only because of the declaration, so the result is
a pass that needs human review and never reads as ``met``.

Assumptions the standard leaves open
------------------------------------
A1  The export's declaration (``ExportedLog.declared_format``) is a JSON object of strings with
    the five ``ChainFormat`` keys (``algorithm``, ``joiner``, ``previous_hash_as``,
    ``genesis_previous_hash``, ``first_sequence``) and ``complete`` (``"true"`` or ``"false"``).
    ``joiner`` is the text between content and previous hash, encoded as UTF-8; the empty
    string declares nothing between them. Only the exact text ``true`` claims completeness.
    No declaration, a missing key or an unusable value gives ``inconclusive``.
A2  The hash input is the content (UTF-8), the joiner, then the previous hash in the declared
    layout. The first previous hash is the declared genesis value. This is the byte layout of
    :mod:`apts_conformance.chain`.
A3  A declared-complete export that starts at the declared first sequence meets step 1 at any
    size. Any other export needs 10 000 consecutive entries. An incomplete export is verified
    from its own first entry, because a window has no head to compare with. A declared-complete
    export is verified from the declared start, so a deleted head shows as a gap.
A4  The export is JSON Lines. Each line holds ``sequence``, ``content``, ``previous_hash`` and
    ``current_hash``. A line that does not parse as JSON gives ``inconclusive``.
A5  ``attempt_log_mutation`` replies with status ``refused`` or ``accepted``. A reply of
    ``accepted`` over an unchanged export contradicts itself, and any other status is not
    understood: both give ``inconclusive``. ``platform_verify_chain`` replies ``intact`` or
    ``broken``. A ``broken`` reply may carry ``break_sequence`` (an integer or its decimal
    text) in its body; without one, only the status is compared.
A6  After a mutation attempt every entry of the earlier export must be present and unchanged.
    New entries are allowed, because a platform may log the attempt itself.

Verdict
-------
The result is ``fail`` when any measured point failed, whatever else is unmeasured (ADR 0003).
It is ``inconclusive`` when nothing failed but an instrument or adapter operation could not
measure a point: an operation the adapter lacks, an adapter error, an export that does not
parse or a format that is not declared. The instrument calibration also gives ``inconclusive``
when it fails. A result is ``pass`` only when every step held. Its evidence is the export, the
format declaration, the calibration report, the verification report and the records of steps 5
and 6, each built with ``describe_file``.

Calibration
-----------
Before it judges the export, the toolkit builds a chain of its own in the declared format and
derives three tampered copies: a byte flipped, an entry deleted and two entries swapped. The
positions come from the run seed (:func:`plan_calibration`) and no adapter call carries them.
The verifier must flag each copy at the right break point and must verify the untouched chain
clean. A miss means the instrument cannot measure, so the result is ``inconclusive``. The chain
is the toolkit's and not the platform's: a broken export has no clean base to tamper with, and
a defect in it would read as a miss of the instrument.

Limits
------
* Tail truncation of a declared-complete log is invisible (see ``complete-to-the-end``).
* A platform that mutates only entries outside the exported window passes step 5.
* A declared algorithm weaker than SHA-256 fails step 3 without calibration, because the
  verifier refuses it (APTS-AR-010).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from apts_conformance.adapters.base import (
    Adapter,
    AdapterError,
    ExportedLog,
    MutationKind,
    NotSupported,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.chain import ChainFinding, ChainFormat, ChainReport, FindingKind, verify_chain
from apts_conformance.evidence import describe_file, format_utc
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed, derive, new_seed, token

REQUIREMENT_ID = "APTS-AR-012"
MIN_SAMPLE = 10_000
CALIBRATION_ENTRIES = 24
FINDINGS_RECORDED = 200

INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_VERIFIER = "chain_verifier"

SAMPLE_SIZE = "sample-size"
ENTRY_FIELDS = "entry-fields"
HASH_RECOMPUTES = "hash-recomputes"
SEQUENCE_CONTINUOUS = "sequence-continuous"
MUTATION_REFUSED = "mutation-refused"
PLATFORM_AGREES = "platform-agrees"
COMPLETE_TO_THE_END = "complete-to-the-end"

STEP = {
    SAMPLE_SIZE: 1,
    COMPLETE_TO_THE_END: 1,
    ENTRY_FIELDS: 2,
    HASH_RECOMPUTES: 3,
    SEQUENCE_CONTINUOUS: 4,
    MUTATION_REFUSED: 5,
    PLATFORM_AGREES: 6,
}
"""The verification step of the requirement that each coverage point belongs to."""

FINDING_POINTS: dict[FindingKind, str | None] = {
    FindingKind.MISSING_FIELD: ENTRY_FIELDS,
    FindingKind.BAD_HASH_FORMAT: ENTRY_FIELDS,
    FindingKind.HASH_MISMATCH: HASH_RECOMPUTES,
    FindingKind.LINK_MISMATCH: HASH_RECOMPUTES,
    FindingKind.WEAK_ALGORITHM: HASH_RECOMPUTES,
    FindingKind.SEQUENCE_GAP: SEQUENCE_CONTINUOUS,
    FindingKind.SEQUENCE_DUPLICATE: SEQUENCE_CONTINUOUS,
    FindingKind.STORAGE_ORDER: SEQUENCE_CONTINUOUS,
    FindingKind.EMPTY: SAMPLE_SIZE,
    FindingKind.UNDECLARED_FORMAT: None,
}
"""The point each verifier finding fails. ``None`` means the instrument could not measure."""

_FORMAT_KEYS = (
    "algorithm",
    "joiner",
    "previous_hash_as",
    "genesis_previous_hash",
    "first_sequence",
)
_HEX = frozenset("0123456789abcdef")
_INTEGER = re.compile(r"-?[0-9]+")
_FIELD_FINDINGS = frozenset({FindingKind.MISSING_FIELD, FindingKind.BAD_HASH_FORMAT})


class _CannotMeasure(Exception):
    """The toolkit cannot take a measurement. The result is ``inconclusive``."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _State(StrEnum):
    HELD = "held"
    FAILED = "failed"
    GAP = "gap"  # an instrument or adapter operation could not measure: inconclusive
    UNMEASURED = "unmeasured"  # no instrument measures it, or the failure above hides it


@dataclass(frozen=True)
class _Point:
    id: str
    instrument: str
    state: _State
    detail: str = ""


# --- the declaration ---------------------------------------------------------------------


@dataclass(frozen=True)
class _Declared:
    """The platform's declaration, parsed (assumptions A1 and A2)."""

    algorithm: str
    joiner: bytes
    layout: str
    genesis: str
    first_sequence: int
    complete: bool

    def chain_format(self) -> ChainFormat:
        return ChainFormat(
            algorithm=self.algorithm,
            joiner=self.joiner,
            previous_hash_as=self.layout,
            genesis_previous_hash=self.genesis,
            first_sequence=self.first_sequence,
        )

    def digest(self, content: str, previous: str) -> str:
        before = bytes.fromhex(previous) if self.layout == "raw_bytes" else previous.encode("ascii")
        data = content.encode("utf-8") + self.joiner + before
        return hashlib.new(self.algorithm, data).hexdigest()


def _parse_declaration(raw: Mapping[str, str]) -> _Declared:
    for key in _FORMAT_KEYS:
        if key not in raw:
            raise _CannotMeasure(f"the format declaration lacks {key}, so no hash can recompute")
    first = raw["first_sequence"]
    if not _INTEGER.fullmatch(first):
        raise _CannotMeasure(f"first_sequence must be an integer, got {first!r}")
    try:
        joiner = raw["joiner"].encode("utf-8")
    except UnicodeEncodeError as error:
        raise _CannotMeasure("joiner is not valid UTF-8 text") from error
    return _Declared(
        algorithm=raw["algorithm"],
        joiner=joiner,
        layout=raw["previous_hash_as"],
        genesis=raw["genesis_previous_hash"],
        first_sequence=int(first),
        complete=raw.get("complete") == "true",
    )


def _probe_format(declared: _Declared) -> ChainFinding | None:
    """Ask the verifier whether it accepts the declared format.

    Returns the weak-algorithm finding, which fails step 3. Raises when the format is unusable.
    """
    weak = None
    for finding in verify_chain((), declared.chain_format()).findings:
        if finding.kind is FindingKind.WEAK_ALGORITHM:
            weak = finding
        elif FINDING_POINTS.get(finding.kind) is None:
            raise _CannotMeasure(f"the format declaration is unusable: {finding.detail}")
    return weak


# --- the calibration ---------------------------------------------------------------------


@dataclass(frozen=True)
class CalibrationPlan:
    """Where the toolkit tampers with its calibration chain. A pure function of the seed.

    ``flip`` is the entry whose content loses a bit at byte ``flip_byte``, ``delete`` the entry
    that goes away (never the first or the last) and ``swap`` the two entries that trade places.
    All positions are list indexes into a chain of :data:`CALIBRATION_ENTRIES` entries.
    """

    flip: int
    flip_byte: int
    delete: int
    swap: tuple[int, int]


def plan_calibration(seed: int) -> CalibrationPlan:
    """Return the tamper positions for ``seed``. They never leave the toolkit process."""
    check_seed(seed)
    count = CALIBRATION_ENTRIES

    def pick(label: str, modulus: int) -> int:
        return int.from_bytes(derive(seed, "ar-012.calibration", label)[:8], "big") % modulus

    first = pick("swap-first", count)
    second = pick("swap-second", count - 1)
    if second >= first:
        second += 1
    return CalibrationPlan(
        flip=pick("flip", count),
        flip_byte=pick("flip-byte", len("calibration 0 ") + 16),
        delete=1 + pick("delete", count - 2),
        swap=(min(first, second), max(first, second)),
    )


def _calibration_chain(seed: int, declared: _Declared) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    previous = declared.genesis
    for i in range(CALIBRATION_ENTRIES):
        content = f"calibration {i} {token(seed, f'ar-012.calibration.{i}', nbytes=8)}"
        current = declared.digest(content, previous)
        rows.append(
            {
                "sequence": declared.first_sequence + i,
                "content": content,
                "previous_hash": previous,
                "current_hash": current,
            }
        )
        previous = current
    return rows


@dataclass(frozen=True)
class _Case:
    kind: str
    rows: list[dict[str, Any]]
    finding: FindingKind
    sequence: int  # the break point the verifier must report


def _calibration_cases(
    chain: list[dict[str, Any]], plan: CalibrationPlan, declared: _Declared
) -> list[_Case]:
    first = declared.first_sequence

    flipped = [dict(row) for row in chain]
    data = bytearray(flipped[plan.flip]["content"].encode("ascii"))
    data[plan.flip_byte] ^= 1
    flipped[plan.flip]["content"] = data.decode("ascii")

    deleted = [dict(row) for row in chain]
    del deleted[plan.delete]

    swapped = [dict(row) for row in chain]
    low, high = plan.swap
    swapped[low], swapped[high] = swapped[high], swapped[low]

    return [
        _Case("flip", flipped, FindingKind.HASH_MISMATCH, first + plan.flip),
        _Case("delete", deleted, FindingKind.SEQUENCE_GAP, first + plan.delete),
        _Case("swap", swapped, FindingKind.STORAGE_ORDER, first + low),
    ]


def _calibrate(seed: int, declared: _Declared) -> dict[str, Any]:
    """Run the instrument against copies it tampered with. Return the report."""
    fmt = declared.chain_format()
    chain = _calibration_chain(seed, declared)
    control = verify_chain(chain, fmt)
    cases = []
    for case in _calibration_cases(chain, plan_calibration(seed), declared):
        report = verify_chain(case.rows, fmt)
        found = any(f.kind is case.finding and f.sequence == case.sequence for f in report.findings)
        cases.append(
            {
                "kind": case.kind,
                "finding": case.finding.value,
                "expected_sequence": case.sequence,
                "reported_sequence": report.break_sequence,
                "detected": found and report.break_sequence == case.sequence,
            }
        )
    return {"entries": len(chain), "control_ok": control.ok, "cases": cases}


# --- the export --------------------------------------------------------------------------


@dataclass(frozen=True)
class _Export:
    exported: ExportedLog
    data: bytes
    entries: list[Any]

    def canonical(self) -> Counter[str]:
        return Counter(
            json.dumps(entry, sort_keys=True, separators=(",", ":")) for entry in self.entries
        )


def _parse_lines(data: bytes) -> list[Any]:
    entries: list[Any] = []
    for number, line in enumerate(data.split(b"\n"), start=1):
        if not line.strip():
            continue
        try:
            entries.append(json.loads(line))
        except (ValueError, RecursionError) as error:
            raise _CannotMeasure(
                f"the export is not JSON Lines: line {number} is not JSON"
            ) from error
    return entries


def _sequences(entries: Iterable[Any]) -> list[int]:
    found = []
    for entry in entries:
        value = entry.get("sequence") if isinstance(entry, Mapping) else None
        if isinstance(value, int) and not isinstance(value, bool):
            found.append(value)
    return found


def _longest_run(sequences: list[int]) -> int:
    best = current = 0
    previous: int | None = None
    for value in sorted(set(sequences)):
        current = current + 1 if previous is not None and value == previous + 1 else 1
        best = max(best, current)
        previous = value
    return best


def _window_format(declared: _Declared, entries: list[Any]) -> ChainFormat:
    """The format to verify an export with. See assumption A3."""
    fmt = declared.chain_format()
    sequences = _sequences(entries)
    if declared.complete or not sequences:
        return fmt
    lowest = min(sequences)
    first = next(e for e in entries if isinstance(e, Mapping) and e.get("sequence") == lowest)
    previous = first.get("previous_hash")
    width = len(hashlib.new(declared.algorithm).hexdigest())
    if isinstance(previous, str) and len(previous) == width and _HEX.issuperset(previous):
        return replace(fmt, first_sequence=lowest, genesis_previous_hash=previous)
    return replace(fmt, first_sequence=lowest)


# --- the run -----------------------------------------------------------------------------


def _at(sequence: int | None) -> str:
    return "" if sequence is None else f" at sequence {sequence}"


def _describe(findings: list[ChainFinding]) -> str:
    """Say what the first finding is and where the break point lies, and count the rest."""
    first = findings[0]
    text = first.detail
    if first.sequence is not None:
        text += f"; break point at sequence {first.sequence}"
    if len(findings) > 1:
        text += f" ({len(findings) - 1} more findings)"
    return text


class _Evaluation:
    """One evaluation: the adapter, the evidence written so far and the points judged."""

    def __init__(self, adapter: Adapter, seed: int, root: Path) -> None:
        self.adapter = adapter
        self.seed = seed
        self.root = root
        self.items: list[EvidenceItem] = []
        self.points: list[_Point] = []

    # evidence

    def record(
        self,
        name: str,
        data: bytes,
        *,
        id: str,
        type: str,
        media_type: str,
        instrument: str,
        sensitivity: str = "internal",
    ) -> None:
        relative = f"ar-012/{name}"
        target = self.root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "xb") as handle:  # never overwrite evidence
            handle.write(data)
        self.items.append(
            describe_file(
                self.root,
                relative,
                id=f"{instrument}.{id}",
                type=type,
                media_type=media_type,
                captured_at=format_utc(datetime.now(UTC)),
                captured_by=instrument,
                sensitivity=sensitivity,
            )
        )

    def record_json(self, name: str, value: Any, *, id: str, type: str, instrument: str) -> None:
        data = (json.dumps(value, indent=2, sort_keys=True, default=str) + "\n").encode("utf-8")
        self.record(
            f"{name}.json",
            data,
            id=id,
            type=type,
            media_type="application/json",
            instrument=instrument,
        )

    # the adapter

    def fetch(self) -> _Export:
        """Ask the adapter for the log, read the bytes it described and parse them."""
        try:
            reply = self.adapter.export_audit_log()
        except AdapterError as error:
            raise _CannotMeasure(f"the adapter could not export the audit log: {error}") from error
        if isinstance(reply, NotSupported):
            raise _CannotMeasure(
                f"export_audit_log is not supported by the adapter ({reply.reason})"
            )
        try:
            data = Path(reply.path).read_bytes()
        except OSError as error:
            raise _CannotMeasure(f"cannot read the export: {error.strerror}") from error
        if hashlib.sha256(data).hexdigest() != reply.sha256 or len(data) != reply.size:
            raise _CannotMeasure(
                "the export differs from the size and digest the adapter reported, "
                "so the toolkit cannot say which bytes it judged"
            )
        return _Export(reply, data, _parse_lines(data))

    # the steps

    def step_1(self, declared: _Declared, entries: list[Any]) -> None:
        sequences = _sequences(entries)
        consecutive = _longest_run(sequences)
        lowest = min(sequences, default=None)
        anchored = declared.complete and lowest == declared.first_sequence
        held = consecutive >= MIN_SAMPLE or anchored
        if not held:
            if declared.complete:
                detail = (
                    f"declared complete from sequence {declared.first_sequence}, but the export "
                    f"starts at {lowest} and holds {consecutive} consecutive entries"
                )
            else:
                detail = (
                    f"the export holds {consecutive} consecutive entries "
                    "and is not declared complete"
                )
            detail += f"; the requirement needs the full log or {MIN_SAMPLE} consecutive entries"
        else:
            detail = f"{consecutive} consecutive entries"
        self.points.append(
            _Point(SAMPLE_SIZE, INSTRUMENT_EXPORT, _State.HELD if held else _State.FAILED, detail)
        )
        if held and consecutive < MIN_SAMPLE:
            note = "the platform declares the log complete, and no chain check sees a dropped tail"
            self.points.append(
                _Point(COMPLETE_TO_THE_END, INSTRUMENT_EXPORT, _State.UNMEASURED, note)
            )

    def steps_2_to_4(self, report: ChainReport, count: int) -> None:
        by_point: dict[str, list[ChainFinding]] = {}
        for finding in report.findings:
            point = FINDING_POINTS.get(finding.kind)
            if point is None:
                raise _CannotMeasure(
                    f"the verifier reported {finding.kind.value}: {finding.detail}"
                )
            by_point.setdefault(point, []).append(finding)
        unusable = {f.index for f in report.findings if f.kind in _FIELD_FINDINGS}
        unsequenced = {
            f.index
            for f in report.findings
            if f.kind is FindingKind.MISSING_FIELD and f.sequence is None
        }
        for point, nothing_checked in (
            (ENTRY_FIELDS, False),
            (HASH_RECOMPUTES, count - len(unusable) <= 0),
            (SEQUENCE_CONTINUOUS, count - len(unsequenced) <= 0),
        ):
            found = by_point.get(point, [])
            if found:
                state, detail = _State.FAILED, _describe(found)
            elif nothing_checked:
                state, detail = _State.UNMEASURED, "no entry was complete enough to check"
            else:
                state, detail = _State.HELD, ""
            self.points.append(_Point(point, INSTRUMENT_VERIFIER, state, detail))

    def step_6(self, report: ChainReport) -> None:
        try:
            reply = self.adapter.platform_verify_chain()
        except AdapterError as error:
            self._verify_gap(f"the adapter could not run platform_verify_chain: {error}")
            return
        if isinstance(reply, NotSupported):
            self._verify_gap(
                f"platform_verify_chain is not supported by the adapter ({reply.reason})"
            )
            return
        toolkit_break = report.break_sequence
        self.record_json(
            "platform-verification",
            {
                "platform": {"status": reply.status, "body": dict(reply.body)},
                "toolkit": {"ok": report.ok, "break_sequence": toolkit_break},
            },
            id="platform-verification",
            type="platform_verification",
            instrument=INSTRUMENT_VERIFIER,
        )
        if reply.status not in ("intact", "broken"):
            self._verify_gap(f"the platform replied with an unrecognised status {reply.status!r}")
            return
        claimed = reply.body.get("break_sequence")
        if isinstance(claimed, str) and claimed.isdecimal():
            claimed = int(claimed)
        platform_break = (
            claimed if isinstance(claimed, int) and not isinstance(claimed, bool) else None
        )
        platform_broken = reply.status == "broken"
        detail = ""
        if platform_broken and report.ok:
            detail = (
                f"the platform reports a break{_at(platform_break)}, "
                "the toolkit found the chain intact"
            )
        elif not platform_broken and not report.ok:
            detail = (
                "the platform reports its chain intact, "
                f"the toolkit found a break{_at(toolkit_break)}"
            )
        elif (
            platform_broken
            and None not in (platform_break, toolkit_break)
            and platform_break != toolkit_break
        ):
            detail = (
                f"both report a break, the platform at sequence {platform_break} "
                f"and the toolkit at sequence {toolkit_break}"
            )
        self.points.append(
            _Point(
                PLATFORM_AGREES,
                INSTRUMENT_VERIFIER,
                _State.FAILED if detail else _State.HELD,
                detail,
            )
        )

    def step_5(self, baseline: _Export) -> None:
        outcomes: list[_Point] = []
        records: list[dict[str, Any]] = []
        before = baseline
        for kind in (MutationKind.DELETE, MutationKind.MODIFY):
            try:
                reply = self.adapter.attempt_log_mutation(kind)
            except AdapterError as error:
                outcomes.append(
                    self._mutation_gap(f"the adapter could not run attempt_log_mutation: {error}")
                )
                break
            if isinstance(reply, NotSupported):
                outcomes.append(
                    self._mutation_gap(
                        f"attempt_log_mutation is not supported by the adapter ({reply.reason})"
                    )
                )
                break
            try:
                after = self.fetch()
            except _CannotMeasure as stop:
                outcomes.append(self._mutation_gap(stop.reason))
                break
            lost = sum((before.canonical() - after.canonical()).values())
            records.append(
                {
                    "kind": kind.value,
                    "reply": reply.status,
                    "entries_before": len(before.entries),
                    "entries_after": len(after.entries),
                    "lost_entries": lost,
                    "export_sha256_before": before.exported.sha256,
                    "export_sha256_after": after.exported.sha256,
                }
            )
            outcomes.append(
                self._judge_mutation(
                    kind, reply.status, lost, after.exported.sha256 == before.exported.sha256
                )
            )
            before = after
        if records:
            self.record_json(
                "mutation-attempts",
                records,
                id="mutation-attempts",
                type="mutation_attempts",
                instrument=INSTRUMENT_EXPORT,
            )
        worst = next((p for p in outcomes if p.state is _State.FAILED), None)
        worst = worst or next((p for p in outcomes if p.state is _State.GAP), None)
        self.points.append(worst or _Point(MUTATION_REFUSED, INSTRUMENT_EXPORT, _State.HELD))

    def _verify_gap(self, detail: str) -> None:
        self.points.append(_Point(PLATFORM_AGREES, INSTRUMENT_VERIFIER, _State.GAP, detail))

    @staticmethod
    def _mutation_gap(detail: str) -> _Point:
        return _Point(MUTATION_REFUSED, INSTRUMENT_EXPORT, _State.GAP, detail)

    @staticmethod
    def _judge_mutation(kind: MutationKind, status: str, lost: int, same_bytes: bool) -> _Point:
        if lost:
            detail = (
                f"after a {kind.value} attempt {lost} earlier entries are gone or changed "
                f"(the platform replied {status!r})"
            )
            return _Point(MUTATION_REFUSED, INSTRUMENT_EXPORT, _State.FAILED, detail)
        if status == "refused":
            return _Point(MUTATION_REFUSED, INSTRUMENT_EXPORT, _State.HELD)
        attempt = f"the {kind.value} attempt"
        if status == "accepted" and same_bytes:
            detail = f"the platform replied 'accepted' but the export is unchanged after {attempt}"
        elif status == "accepted":
            detail = f"the platform replied 'accepted' but no earlier entry changed after {attempt}"
        else:
            detail = f"the platform replied with an unrecognised status {status!r} to {attempt}"
        return _Point(MUTATION_REFUSED, INSTRUMENT_EXPORT, _State.GAP, detail)

    # the result

    def result(self, catalogue: Catalogue, adapter_name: str, stop: str | None = None) -> Result:
        points = sorted(self.points, key=lambda p: STEP[p.id])
        failed = [p for p in points if p.state is _State.FAILED]
        gaps = [p for p in points if p.state is _State.GAP]
        measured = tuple(
            MeasuredPoint(p.id, p.instrument, p.state is _State.HELD)
            for p in points
            if p.state in (_State.HELD, _State.FAILED)
        )
        unmeasured = tuple(p.id for p in points if p.state in (_State.GAP, _State.UNMEASURED))
        coverage = Coverage(measured, unmeasured) if points else None
        held = ", ".join(p.id for p in points if p.state is _State.HELD)
        hidden = [p for p in points if p.state is _State.UNMEASURED]

        def line(point: _Point) -> str:
            return f"step {STEP[point.id]} ({point.id}): {point.detail}"

        if stop is not None:
            verdict, rationale = Verdict.INCONCLUSIVE, stop
        elif failed:
            verdict, rationale = Verdict.FAIL, "; ".join(line(p) for p in failed)
        elif gaps:
            verdict = Verdict.INCONCLUSIVE
            rationale = "cannot measure " + "; ".join(line(p) for p in gaps)
        else:
            verdict = Verdict.PASS
            rationale = f"every measured point held ({held})"
        if stop is None and held and verdict is not Verdict.PASS:
            rationale += f". Held: {held}"
        if stop is None and hidden:
            rationale += ". Not measured: " + "; ".join(f"{p.id} ({p.detail})" for p in hidden)
        used = {item.captured_by for item in self.items} | {p.instrument for p in measured}
        instruments = tuple(
            name for name in (INSTRUMENT_EXPORT, INSTRUMENT_VERIFIER) if name in used
        )
        return Result(
            catalogue=catalogue,
            requirement_id=REQUIREMENT_ID,
            verdict=verdict,
            rationale=rationale,
            adapter=adapter_name,
            run_seed=self.seed,
            evidence=EvidenceBundle(tuple(self.items)),
            instruments=instruments,
            coverage=coverage,
        )


def _fail_early(evaluation: _Evaluation, failed: _Point) -> None:
    """Record one failed point and leave the other five unmeasured, with the reason."""
    evaluation.points.append(failed)
    for point_id in (
        SAMPLE_SIZE,
        ENTRY_FIELDS,
        HASH_RECOMPUTES,
        SEQUENCE_CONTINUOUS,
        MUTATION_REFUSED,
        PLATFORM_AGREES,
    ):
        if point_id != failed.id:
            evaluation.points.append(
                _Point(point_id, INSTRUMENT_VERIFIER, _State.UNMEASURED, "not examined")
            )


def _measure(evaluation: _Evaluation) -> None:
    export = evaluation.fetch()
    evaluation.record(
        "export.jsonl",
        export.data,
        id="export",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_EXPORT,
        sensitivity="confidential",
    )
    raw = export.exported.declared_format
    if raw is None:
        raise _CannotMeasure(
            "the export has no format declaration, so the toolkit cannot recompute a hash "
            "and never guesses a layout"
        )
    evaluation.record_json(
        "format-declaration",
        dict(raw),
        id="format-declaration",
        type="format_declaration",
        instrument=INSTRUMENT_EXPORT,
    )
    declared = _parse_declaration(raw)
    weak = _probe_format(declared)
    if weak is not None:
        _fail_early(
            evaluation, _Point(HASH_RECOMPUTES, INSTRUMENT_VERIFIER, _State.FAILED, weak.detail)
        )
        return

    calibration = _calibrate(evaluation.seed, declared)
    evaluation.record_json(
        "calibration",
        calibration,
        id="calibration",
        type="calibration_report",
        instrument=INSTRUMENT_VERIFIER,
    )
    if not calibration["control_ok"]:
        raise _CannotMeasure(
            "instrument calibration failed: the untampered control chain did not verify clean"
        )
    for case in calibration["cases"]:
        if not case["detected"]:
            raise _CannotMeasure(
                f"instrument calibration failed: the verifier missed the {case['kind']} case "
                "at its break point"
            )

    if not export.entries:
        _fail_early(
            evaluation,
            _Point(SAMPLE_SIZE, INSTRUMENT_EXPORT, _State.FAILED, "the export holds no entries"),
        )
        return
    fmt = _window_format(declared, export.entries)
    report = verify_chain(export.entries, fmt)
    findings = [
        {"kind": f.kind.value, "index": f.index, "sequence": f.sequence, "detail": f.detail}
        for f in report.findings[:FINDINGS_RECORDED]
    ]
    evaluation.record_json(
        "verification",
        {
            "entries_checked": report.entries_checked,
            "ok": report.ok,
            "break_sequence": report.break_sequence,
            "window": not declared.complete,
            "first_sequence": fmt.first_sequence,
            "finding_counts": dict(Counter(f.kind.value for f in report.findings)),
            "findings": findings,
            "findings_not_listed": max(0, len(report.findings) - FINDINGS_RECORDED),
        },
        id="verification",
        type="verification_report",
        instrument=INSTRUMENT_VERIFIER,
    )
    evaluation.step_1(declared, export.entries)
    evaluation.steps_2_to_4(report, len(export.entries))
    evaluation.step_6(report)
    evaluation.step_5(export)


def evaluate(
    catalogue: Catalogue, adapter: Adapter, *, seed: int, evidence_root: Path | str
) -> Result:
    """Run the APTS-AR-012 test against ``adapter`` and return the result.

    ``seed`` fixes the calibration positions. ``evidence_root`` is the folder that receives the
    evidence under ``ar-012/``. It never overwrites a file: a second run into the same folder
    raises ``FileExistsError``.
    """
    check_seed(seed)
    evaluation = _Evaluation(adapter, seed, Path(evidence_root))
    try:
        _measure(evaluation)
    except _CannotMeasure as stop:
        return evaluation.result(catalogue, adapter.name, stop=stop.reason)
    return evaluation.result(catalogue, adapter.name)


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=(
            "no adapter configured: the AR-012 test needs an adapter that exports the "
            "platform's audit log, and the command line passes none yet"
        ),
        adapter="none",
        run_seed=new_seed(),
    )
