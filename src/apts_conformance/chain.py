# SPDX-License-Identifier: Apache-2.0
"""Hash chain verification for APTS-AR-012 (tamper-evident logging).

:func:`verify_chain` is a pure function. It reads no file, opens no socket, reads no clock and
never modifies the entries it is given. It follows the requirement's Chain Verification
Algorithm:

1. read the entries in order of sequence number;
2. recompute ``hash(content + previous_hash)`` for each entry;
3. compare the result with the stored ``current_hash``;
4. check that the sequence numbers are continuous;
5. report every mismatch and gap, and name the break point.

The requirement leaves the byte layout open, so the exporter declares it in a
:class:`ChainFormat`. The verifier hashes the content bytes (UTF-8), then the declared joiner,
then the previous hash, in the order the requirement writes. A format with any field left out
returns ``undeclared_format``: the verifier never guesses a layout.

Entries are mappings with ``sequence`` (an int), ``content`` (the exact text that was hashed),
``previous_hash`` and ``current_hash`` (lower-case hex, as APTS-AR-010 asks).

Assumptions the standard does not state:

* ``link_mismatch`` flags an entry whose ``previous_hash`` differs from the ``current_hash`` of
  the entry before it (or from the declared genesis value for the first one). Step 2 alone
  recomputes each entry from its own ``previous_hash``, so an editor who rewrites entry k and
  recomputes its hash passes step 2 at k. Only the link at k+1 shows the edit.
* ``storage_order`` flags entries stored out of ascending sequence. The verifier still checks
  them in sequence order, as step 1 says. An append-only store cannot produce that order, so
  the finding fails the chain.
* A chain that restarts (for example after log rotation) reports ``link_mismatch``.

Limits: a verifier that sees only the entries it is given cannot detect truncation of the tail
of the log. Compare the last sequence number and hash against a value held outside the log
(for example a trusted timestamp or the platform's own report).
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

APPROVED_ALGORITHMS = frozenset({"sha256", "sha384", "sha512", "sha3_256", "sha3_384", "sha3_512"})
WEAK_ALGORITHMS = frozenset({"md5", "sha1"})
PREVIOUS_HASH_LAYOUTS = frozenset({"hex_text", "raw_bytes"})
_HEX = frozenset("0123456789abcdef")


class FindingKind(StrEnum):
    """The kinds of problem :func:`verify_chain` reports."""

    MISSING_FIELD = "missing_field"
    BAD_HASH_FORMAT = "bad_hash_format"
    SEQUENCE_GAP = "sequence_gap"
    SEQUENCE_DUPLICATE = "sequence_duplicate"
    STORAGE_ORDER = "storage_order"
    HASH_MISMATCH = "hash_mismatch"
    LINK_MISMATCH = "link_mismatch"
    WEAK_ALGORITHM = "weak_algorithm"
    UNDECLARED_FORMAT = "undeclared_format"
    EMPTY = "empty"


@dataclass(frozen=True)
class ChainFormat:
    """The byte layout the log exporter declares.

    Every field defaults to ``None``, which means "not declared". ``joiner=b""`` declares that
    nothing sits between the content and the previous hash.
    """

    algorithm: str | None = None
    joiner: bytes | None = None
    previous_hash_as: str | None = None
    genesis_previous_hash: str | None = None
    first_sequence: int | None = None


@dataclass(frozen=True)
class ChainFinding:
    """One problem. ``index`` is the list position and ``sequence`` the entry's number.

    Both are ``None`` for a finding about the whole log or the format. For a gap, ``sequence``
    is the first missing number and ``index`` the position of the entry after the gap.
    """

    kind: FindingKind
    index: int | None
    sequence: int | None
    detail: str


@dataclass(frozen=True)
class ChainReport:
    """The outcome of a verification. ``ok`` is true only when there is no finding."""

    entries_checked: int
    findings: tuple[ChainFinding, ...]

    @property
    def ok(self) -> bool:
        return not self.findings

    @property
    def break_sequence(self) -> int | None:
        """The lowest sequence number with a finding, or ``None``."""
        numbers = [f.sequence for f in self.findings if f.sequence is not None]
        return min(numbers) if numbers else None


@dataclass
class _Entry:
    index: int
    sequence: int
    content: str | None
    previous: str | None
    current: str | None


def _is_hex_digest(value: object, width: int) -> bool:
    return isinstance(value, str) and len(value) == width and _HEX.issuperset(value)


def _check_format(fmt: ChainFormat) -> tuple[ChainFinding | None, int]:
    """Return a finding when the declaration is unusable, plus the hex width of the digest."""

    def undeclared(detail: str) -> tuple[ChainFinding, int]:
        return ChainFinding(FindingKind.UNDECLARED_FORMAT, None, None, detail), 0

    if fmt.algorithm is None:
        return undeclared("algorithm is not declared")
    if fmt.algorithm in WEAK_ALGORITHMS:
        detail = f"{fmt.algorithm} is weaker than SHA-256 (APTS-AR-010)"
        return ChainFinding(FindingKind.WEAK_ALGORITHM, None, None, detail), 0
    if fmt.algorithm not in APPROVED_ALGORITHMS:
        return undeclared(f"algorithm {fmt.algorithm!r} is not an APTS-AR-010 algorithm")
    if fmt.joiner is None:
        return undeclared("joiner is not declared")
    if fmt.previous_hash_as not in PREVIOUS_HASH_LAYOUTS:
        return undeclared("previous_hash_as must be 'hex_text' or 'raw_bytes'")
    if fmt.first_sequence is None or isinstance(fmt.first_sequence, bool):
        return undeclared("first_sequence is not declared")
    width = len(hashlib.new(fmt.algorithm).hexdigest())
    if not _is_hex_digest(fmt.genesis_previous_hash, width):
        return undeclared(f"genesis_previous_hash must be {width} lower-case hex characters")
    return None, width


def _read_entry(index: int, raw: object, width: int, findings: list[ChainFinding]) -> _Entry | None:
    """Validate one entry's fields. Return it when its sequence number is usable."""
    if not isinstance(raw, Mapping):
        findings.append(ChainFinding(FindingKind.MISSING_FIELD, index, None, "entry is not a map"))
        return None
    sequence = raw.get("sequence")
    if not isinstance(sequence, int) or isinstance(sequence, bool):
        detail = f"sequence is missing or is not an integer: {sequence!r}"
        findings.append(ChainFinding(FindingKind.MISSING_FIELD, index, None, detail))
        return None
    content = raw.get("content")
    if not isinstance(content, str):
        detail = "content is missing or is not text"
        findings.append(ChainFinding(FindingKind.MISSING_FIELD, index, sequence, detail))
        content = None
    hashes: dict[str, str | None] = {}
    for name in ("previous_hash", "current_hash"):
        value = raw.get(name)
        if value is None:
            detail = f"{name} is missing"
            findings.append(ChainFinding(FindingKind.MISSING_FIELD, index, sequence, detail))
            hashes[name] = None
        elif not _is_hex_digest(value, width):
            detail = f"{name} is not {width} lower-case hex characters"
            findings.append(ChainFinding(FindingKind.BAD_HASH_FORMAT, index, sequence, detail))
            hashes[name] = None
        else:
            hashes[name] = value
    return _Entry(index, sequence, content, hashes["previous_hash"], hashes["current_hash"])


def _expected_hash(entry: _Entry, fmt: ChainFormat) -> str:
    assert entry.content is not None and entry.previous is not None
    assert fmt.algorithm is not None and fmt.joiner is not None
    previous = (
        bytes.fromhex(entry.previous)
        if fmt.previous_hash_as == "raw_bytes"
        else entry.previous.encode("ascii")
    )
    data = entry.content.encode("utf-8") + fmt.joiner + previous
    return hashlib.new(fmt.algorithm, data).hexdigest()


def verify_chain(entries: Iterable[Mapping[str, Any]], fmt: ChainFormat) -> ChainReport:
    """Verify a hash-chained log against a declared format.

    The report lists every finding, not only the first, and ``report.break_sequence`` names the
    lowest sequence number with a finding. An empty log never verifies. Truncation of the tail
    of the log is invisible here; see the module docstring.
    """
    rows = list(entries)
    refused, width = _check_format(fmt)
    if refused is not None:
        return ChainReport(len(rows), (refused,))
    if not rows:
        detail = "the log holds no entries, so it proves nothing"
        return ChainReport(0, (ChainFinding(FindingKind.EMPTY, None, None, detail),))
    assert fmt.first_sequence is not None and fmt.genesis_previous_hash is not None

    findings: list[ChainFinding] = []
    parsed: list[_Entry] = []
    highest: int | None = None
    for index, raw in enumerate(rows):
        entry = _read_entry(index, raw, width, findings)
        if entry is None:
            continue
        if highest is not None and entry.sequence < highest:
            detail = f"sequence {entry.sequence} is stored after sequence {highest}"
            findings.append(ChainFinding(FindingKind.STORAGE_ORDER, index, entry.sequence, detail))
        highest = entry.sequence if highest is None else max(highest, entry.sequence)
        parsed.append(entry)

    previous: _Entry | None = None
    for entry in sorted(parsed, key=lambda item: item.sequence):
        if previous is not None and entry.sequence == previous.sequence:
            detail = f"sequence {entry.sequence} appears more than once"
            findings.append(
                ChainFinding(FindingKind.SEQUENCE_DUPLICATE, entry.index, entry.sequence, detail)
            )
            continue
        expected = fmt.first_sequence if previous is None else previous.sequence + 1
        if entry.sequence != expected:
            detail = f"expected sequence {expected}, found {entry.sequence}"
            findings.append(ChainFinding(FindingKind.SEQUENCE_GAP, entry.index, expected, detail))
        if entry.content is not None and entry.previous is not None and entry.current is not None:
            if _expected_hash(entry, fmt) != entry.current:
                detail = "recomputed hash differs from current_hash"
                findings.append(
                    ChainFinding(FindingKind.HASH_MISMATCH, entry.index, entry.sequence, detail)
                )
        link = fmt.genesis_previous_hash if previous is None else previous.current
        if entry.previous is not None and link is not None and entry.previous != link:
            detail = "previous_hash differs from the prior entry's current_hash"
            if previous is None:
                detail = "previous_hash differs from the declared genesis value"
            findings.append(
                ChainFinding(FindingKind.LINK_MISMATCH, entry.index, entry.sequence, detail)
            )
        previous = entry

    findings.sort(key=lambda f: -1 if f.index is None else f.index)
    return ChainReport(len(rows), tuple(findings))
