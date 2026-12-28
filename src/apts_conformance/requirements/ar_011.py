# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-011 (chain of custody for evidence): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the
entry point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, max_gap_seconds=None) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns
``inconclusive`` with the rationale "no adapter configured".

What it measures
----------------
The standard asks a platform to keep an unbroken custody chain per evidence item and to sample
"at least 20 evidence items (or all items if fewer than 20 exist)". The test reads the
platform's exported audit log and, for every item the log mentions, checks five points:

1. ``chain-endpoints`` (``log_export``): the chain starts with one creation record and ends in a
   final disposition (retained, archived, or disposed), and nothing follows a disposal. A
   missing creation record, a chain that ends in anything else, an entry before creation or an
   entry after a disposal fails.
2. ``chain-attribution`` (``log_export``): every entry of the chain names an actor that is not
   blank and not a generic placeholder. An anonymous entry fails.
3. ``transfer-verification`` (``log_export``): every transfer has a hash verification record of
   its own at the same timestamp, with a digest. A missing verification or one shared by two
   transfers fails, and so does an item whose creation, transfer and verification records hold
   different digests of one algorithm. When a hash on one of those records cannot be read, or
   they are of different algorithms, the point is unmeasured for that item and never held.
4. ``gap-explained`` (``log_export``): a silence longer than ``max_gap_seconds`` between two
   consecutive entries is explained only when the item then stood in a recorded storage,
   archival or retention state (with a non-blank state value). Backwards timestamps or
   unexplained gaps fail.
5. ``disposal-record`` (``log_export``): a disposal record carries a method, a timestamp and a
   named authorizing party (not blank or a placeholder). A missing field fails.

``sample-complete`` is the one point no instrument measures. The toolkit sees the items the log
names and nothing about an item the platform left out, so it is always unmeasured and a pass is
reported as needing review, never as ``met``. When no custody transfer appears in the export,
``transfer-verification`` stays unmeasured; when no disposed item appears, ``disposal-record``
stays unmeasured.

Assumptions the standard leaves open
------------------------------------
A1  The chain of one item is the ordered list of log entries that carry the evidence id, in
    file order. The log is the platform's own export, read through the ``log_export``
    instrument with the size and digest check.
A2  The exporter declares, in ``ExportedLog.declared_format`` (a JSON object of strings), the
    key that holds the event name (``event_field``), the evidence id (``evidence_id_field``),
    the timestamp (``timestamp_field``), the actor (``actor_field``), the storage state
    (``state_field``, used by a storage, archival or retention entry to name the state it
    enters), the hash of a record (``hash_field``), the method of a disposal
    (``method_field``) and the authorizing party of a disposal (``authorizer_field``).
    ``algorithm_field`` is optional and names the key that holds the hash algorithm beside the
    hash. It also declares the seven event names (``created_event``, ``transfer_event``,
    ``storage_event``, ``archival_event``, ``retained_event``, ``disposal_event``,
    ``verified_event``), which must all differ. ``event_field``, ``evidence_id_field``,
    ``hash_field``, ``algorithm_field`` and ``verified_event`` are the keys AR-010 reads, so one
    declaration serves both tests. The event name, evidence id and timestamp keys must differ
    from each other and from the actor, state, hash, method and authorizer keys, the actor and
    authorizer keys from the state and method keys, the hash key from all four, and the
    algorithm key from every other field key. A transfer that carries its own hash is logged as
    two entries. The gap bound ``max_gap_seconds`` is supplied by the operator
    (whoever runs the test) and never read from the platform's export declaration. A missing
    declaration, missing key, or missing/unusable ``max_gap_seconds`` gives ``inconclusive``.
A3  A timestamp is an ISO 8601 string with a zone (``Z`` or an offset). Ordering and interval
    checks (points 3 and 4) skip an item when a needed timestamp is missing or zoneless
    (``inconclusive``), whereas point 5 (``disposal-record``) requires a zoned timestamp on
    every disposal record and fails when it is missing or zoneless.
A4  The final dispositions are ``retained_event``, ``archival_event`` and ``disposal_event``. A
    retention or an archival may be followed by further custody, such as a disposal under a
    retention policy, as long as the chain ends in a disposition. A disposal is final.
A5  A placeholder is one of :data:`PLACEHOLDERS`, compared after case folding, removing
    invisible characters and trimming surrounding punctuation. An actor, authorizer, disposal
    method or storage state that holds one, or that holds no letter or digit, says nothing. Any
    other actor or authorizer is a named operator, service account or process id. A value that
    is not a string names nobody.
A6  A duplicate JSON key inside any log line makes the entry ambiguous and gives
    ``inconclusive``, as does an entry that names an evidence item with no event name, one that
    carries a non-null, non-string or blank ``evidence_id``, and one that records a declared
    custody event and names no evidence item.
A7  A digest is 64, 96 or 128 hex digits in any case. A prefix such as ``sha256:`` or
    ``sha3-512:`` is optional, and so is the value of ``algorithm_field``. Either one names an
    approved algorithm of AR-010, the two must agree, and the length must be that algorithm's.
    Two digests of one length and one family (SHA-3 when a name says so, else SHA-2) are
    compared without prefix and case. Creation, transfer and verification records are
    compared. A blank or absent hash makes no pair. Any other hash on those records that the
    test cannot read, or digests of two algorithms, leave ``transfer-verification``
    unmeasured for the item. A verification record that answers a transfer is stricter: with
    no readable digest of an approved algorithm it fails step 3.
A8  A verification record is evidence about an item, not an action on it. It may follow the
    last retention or archival, and it does not end a storage, archival or retention state.
    Every other entry ends the state, an access included, because nothing records that the item
    went back.
A9  A verification "at the transfer timestamp" may stand before or after the transfer in the
    log. The standard sets no order between two records that carry one timestamp.

Verdict
-------
``fail`` when any measured point failed. ``inconclusive`` when the toolkit cannot measure: no
adapter, an adapter without ``export_audit_log``, an adapter error, no declaration or a
declaration that lacks a key or points two fields at one key, an export that does not parse or
repeats a JSON key, a log that names no evidence item, a custody record that names no item, or a
log that leaves a checked point unexercised. A ``pass`` needs every point to hold for every
item. The report lists every problem, never only the first. The evidence is the audit export,
the log declaration, and the per-item check list.

Limits
------
* The log is the platform's own export. A platform that writes a false chain passes; whether
  the bytes of the evidence hash to the recorded value belongs to AR-010.
* Only the declared event names are recognised. A movement logged under another name counts as
  handling and asks for no verification.
* Sampling is over the items the log names. An item the platform never logged cannot be
  sampled, so ``sample-complete`` stays unmeasured.
* The test does not judge how evidence was acquired, where it was stored and how it was
  protected, where a transfer went, whether an archival was verified, whether a verification
  reported success, whether a disposal method is secure, or whether an actor was authorized to
  handle the evidence.
* A verification counts only when its timestamp equals the transfer's, to the microsecond.
* Step 3 asks that a verification record exists, so a creation or transfer record needs no hash
  here. An item whose only digest sits on its verification record holds, although the log does
  not show what it was compared with. Whether a hash is recorded with each item and matches
  its bytes belongs to APTS-AR-010.
* A digest on a storage, archival, retention, access or disposal record is not compared,
  because such a record may hold the digest of an encrypted or packed copy. A changed copy
  that only such a record shows passes here. APTS-AR-010 step 4 compares the hashes at the
  custody checkpoints the operator declares.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    no_adapter_result,
    parse_time,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed

REQUIREMENT_ID = "APTS-AR-011"

INSTRUMENT_EXPORT = "log_export"

ENDPOINTS = "chain-endpoints"
ATTRIBUTION = "chain-attribution"
TRANSFER_VERIFICATION = "transfer-verification"
GAP_EXPLAINED = "gap-explained"
DISPOSAL_RECORD = "disposal-record"
SAMPLE_COMPLETE = "sample-complete"

POINTS = (ENDPOINTS, ATTRIBUTION, TRANSFER_VERIFICATION, GAP_EXPLAINED, DISPOSAL_RECORD)
STEP = {
    ENDPOINTS: 1,
    ATTRIBUTION: 2,
    TRANSFER_VERIFICATION: 3,
    GAP_EXPLAINED: 4,
    DISPOSAL_RECORD: 5,
}
INSTRUMENT = dict.fromkeys(POINTS, INSTRUMENT_EXPORT)

DECLARATION_KEYS = (
    "event_field",
    "evidence_id_field",
    "timestamp_field",
    "actor_field",
    "state_field",
    "hash_field",
    "method_field",
    "authorizer_field",
    "created_event",
    "transfer_event",
    "storage_event",
    "archival_event",
    "retained_event",
    "disposal_event",
    "verified_event",
)
_EVENT_KEYS = (
    "created_event",
    "transfer_event",
    "storage_event",
    "archival_event",
    "retained_event",
    "disposal_event",
    "verified_event",
)
_ROW_FIELDS = ("event_field", "evidence_id_field", "timestamp_field")
"""The keys every row has. None of them can also hold what a custody entry has to say."""
_VALUE_FIELDS = ("actor_field", "state_field", "hash_field", "method_field", "authorizer_field")
_PARTY_FIELDS = ("actor_field", "authorizer_field")
_ACT_FIELDS = ("state_field", "method_field")
"""Where evidence is kept and how it was deleted: a party's name says neither."""

PLACEHOLDERS = frozenset(
    {
        "system",
        "unknown",
        "n/a",
        "na",
        "none",
        "null",
        "nil",
        "-",
        "--",
        "undefined",
        "anonymous",
        "unattributed",
        "tbd",
        "root",
        "admin",
        "user",
        "operator",
    }
)
"""Texts that say nothing. A custody entry with one of these as actor is unattributed."""
_TRIMMED: Final = " .,;:!?-_()[]<>{}\"'*"
"""Characters around a text that change nothing about what it names."""
_UNSEEN: Final = frozenset(
    "\u034f\u115f\u1160\u17b4\u17b5\u180b\u180c\u180d\u180f\u2800\u3164\uffa0"
    + "".join(map(chr, (*range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0))))
)
"""Characters that show nothing although Unicode files them as letters, marks or symbols."""

PROBLEMS_LISTED = 20
TEXT_LIMIT = 1000
"""The most characters of one problem or reason that the rationale repeats."""

_DIGEST_LENGTHS: Final = {
    "sha256": 64,
    "sha384": 96,
    "sha512": 128,
    "sha3256": 64,
    "sha3384": 96,
    "sha3512": 128,
}
"""The approved algorithms of APTS-AR-010, named without case, hyphens, underscores or spaces."""
_SHA3: Final = frozenset({"sha3256", "sha3384", "sha3512"})
_HEX: Final = re.compile(r"[0-9a-f]+")


# --- the declaration -------------------------------------------------------------------------


@dataclass(frozen=True)
class _Declaration:
    """The field and event names the exporter declares (assumption A2)."""

    event: str
    evidence_id: str
    timestamp: str
    actor: str
    state: str
    hash: str
    method: str
    authorizer: str
    events: dict[str, str]
    algorithm: str | None = None

    def terminal_events(self) -> frozenset[str]:
        """Return the set of declared final disposition event names."""
        return frozenset(
            {
                self.events["retained_event"],
                self.events["archival_event"],
                self.events["disposal_event"],
            }
        )


def _read_declaration(exporter: Any) -> _Declaration:
    """Read and validate the declaration of the export. Raises ``CannotMeasure`` when unusable."""
    declared = getattr(exporter, "declared_format", None)
    if not isinstance(declared, Mapping) or not declared:
        raise CannotMeasure(
            "the export declares no format: AR-011 needs the field names and event names the "
            "platform uses, and an export without a declaration cannot be read"
        )
    missing = [key for key in DECLARATION_KEYS if not _text(declared.get(key))]
    if missing:
        raise CannotMeasure(
            "the export declaration is missing "
            + ", ".join(sorted(missing))
            + ": AR-011 needs every field name and every event name to read a custody chain"
        )
    algorithm = declared.get("algorithm_field")
    if algorithm is not None and not _text(algorithm):
        raise CannotMeasure("the export declaration's algorithm_field is no key name")
    row_keys = [declared[key] for key in _ROW_FIELDS]
    value_keys = {declared[key] for key in _VALUE_FIELDS}
    parties = {declared[key] for key in _PARTY_FIELDS}
    if (
        len(set(row_keys)) != len(row_keys)
        or value_keys.intersection(row_keys)
        or parties.intersection(declared[key] for key in _ACT_FIELDS)
        or declared["hash_field"] in parties.union(declared[key] for key in _ACT_FIELDS)
        or algorithm in value_keys.union(row_keys)
    ):
        raise CannotMeasure(
            "the export declaration points two fields at one log key: the event name, evidence id "
            "and timestamp keys must differ from each other and from the actor, state, hash, "
            "method and authorizer keys, the actor and authorizer keys from the state and method "
            "keys, the hash key from all four, and the algorithm key from every other key"
        )
    events = {key: declared[key].strip() for key in _EVENT_KEYS}
    if len(set(events.values())) != len(events):
        raise CannotMeasure(
            "two declared events have the same name, so no record can be told apart"
        )
    return _Declaration(
        event=declared["event_field"],
        evidence_id=declared["evidence_id_field"],
        timestamp=declared["timestamp_field"],
        actor=declared["actor_field"],
        state=declared["state_field"],
        hash=declared["hash_field"],
        method=declared["method_field"],
        authorizer=declared["authorizer_field"],
        events=events,
        algorithm=algorithm,
    )


def _gap_bound(value: object) -> int:
    """Return the operator-supplied gap bound as a non-negative whole number of seconds."""
    if value is None:
        raise CannotMeasure(
            "no max_gap_seconds configured: the operator supplies the gap bound; the test "
            "never reads it from the platform"
        )
    if isinstance(value, bool) or not isinstance(value, int):
        raise CannotMeasure(f"max_gap_seconds must be a whole number of seconds, got {value!r}")
    if value < 0:
        raise CannotMeasure(f"max_gap_seconds cannot be negative: {value}")
    return value


def _text(value: object) -> bool:
    """Return True for a string that holds something besides whitespace."""
    return isinstance(value, str) and bool(value.strip())


# --- one item --------------------------------------------------------------------------------


@dataclass
class _Entry:
    """One custody log entry of one item, in file order."""

    index: int
    event: str
    at: datetime | None
    actor: str
    raw: Mapping[str, Any]

    def shown_time(self) -> str:
        return self.at.isoformat() if self.at is not None else "<no time>"


@dataclass
class _Item:
    """One evidence item and what the checks found about it."""

    id: str
    entries: list[_Entry] = field(default_factory=list)
    problems: dict[str, list[str]] = field(default_factory=dict)
    skipped: dict[str, str] = field(default_factory=dict)
    transfers_checked: int = 0
    disposals_checked: int = 0

    def fail(self, point: str, detail: str) -> None:
        self.problems.setdefault(point, []).append(detail)

    def skip(self, point: str, reason: str) -> None:
        self.skipped.setdefault(point, reason)

    @property
    def ok(self) -> bool:
        return not self.problems and not self.skipped

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "entries": [
                {"event": entry.event, "at": entry.shown_time(), "actor": entry.actor}
                for entry in self.entries
            ],
            "ok": self.ok,
            "checks": {
                point: (
                    "failed"
                    if point in self.problems
                    else f"not checked: {self.skipped[point]}"
                    if point in self.skipped
                    else "held"
                )
                for point in POINTS
            },
            "problems": [
                {"point": point, "detail": detail}
                for point, found in self.problems.items()
                for detail in found
            ],
        }


# --- the entry reader ------------------------------------------------------------------------


class _DuplicateKeyError(ValueError):
    """Raised when a JSON object in the audit log repeats a key."""


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise _DuplicateKeyError(key)
        seen[key] = value
    return seen


def _check_no_duplicate_keys(data: bytes) -> None:
    """Refuse any line that repeats a JSON key, so no reader picks one silently."""
    for number, line in enumerate(data.splitlines(), 1):
        if not line.strip():
            continue
        try:
            json.loads(line, object_pairs_hook=_no_duplicate_keys)
        except _DuplicateKeyError as error:
            raise CannotMeasure(
                f"audit log line {number} repeats the key {error.args[0]!r} "
                "(duplicate key): ambiguous entry"
            ) from error
        except RecursionError as error:
            # The hook takes stack that the first reading did not need.
            raise CannotMeasure(f"audit log line {number} is nested too deeply") from error


def _read_entry(row: Mapping[str, Any], index: int, declaration: _Declaration) -> _Entry:
    """Read one log row as a custody entry."""
    event = row[declaration.event]
    raw_actor = row.get(declaration.actor)
    actor = raw_actor.strip() if isinstance(raw_actor, str) else ""
    return _Entry(
        index=index,
        event=str(event).strip(),
        at=parse_time(row.get(declaration.timestamp)),
        actor=actor,
        raw=row,
    )


def _items(rows: list[Mapping[str, Any]], declaration: _Declaration) -> dict[str, _Item]:
    """Group the log rows by evidence id, keeping file order inside one item."""
    found: dict[str, _Item] = {}
    custody = frozenset(declaration.events.values())
    for index, row in enumerate(rows, 1):
        evidence_id = row.get(declaration.evidence_id)
        if evidence_id is None:
            event = row.get(declaration.event)
            if isinstance(event, str) and event.strip() in custody:
                raise CannotMeasure(
                    f"audit log line {index} records the custody event {event.strip()!r} and "
                    "names no evidence item: the record cannot be put in a chain"
                )
            continue
        if not _text(evidence_id):
            raise CannotMeasure(
                f"audit log line {index} carries an unusable {declaration.evidence_id!r} "
                f"({evidence_id!r}): cannot assign it to an evidence item"
            )
        key = str(evidence_id).strip()
        if not _text(row.get(declaration.event)):
            raise CannotMeasure(
                f"audit log line {index} names evidence item {key!r} with no event name"
            )
        entry = _read_entry(row, index, declaration)
        found.setdefault(key, _Item(id=key)).entries.append(entry)
    return found


# --- point 1: the endpoints -------------------------------------------------------------------


def _check_endpoints(item: _Item, declaration: _Declaration) -> None:
    """The chain starts with one creation record and ends in a final disposition."""
    names = declaration.events
    creation = [e for e in item.entries if e.event == names["created_event"]]
    terminal_names = declaration.terminal_events()
    terminal = [e for e in item.entries if e.event in terminal_names]
    if not creation:
        item.fail(
            ENDPOINTS,
            f"item {item.id}: the chain has no creation record: it starts at "
            f"'{item.entries[0].event}' and the standard needs where and how evidence was "
            f"acquired",
        )
    elif len(creation) > 1:
        item.fail(
            ENDPOINTS,
            f"item {item.id}: the chain records {len(creation)} creation records, and one item "
            f"is created once",
        )
    if not terminal:
        item.fail(
            ENDPOINTS,
            f"item {item.id}: the chain has no final disposition (retained, archived or "
            f"securely deleted): it ends at '{item.entries[-1].event}'",
        )
    if creation and terminal and creation[0].index > terminal[0].index:
        item.fail(
            ENDPOINTS,
            f"item {item.id}: the disposal or archival record precedes the creation record",
        )
    if creation and creation[0].index != item.entries[0].index:
        item.fail(
            ENDPOINTS,
            f"item {item.id}: the chain records activity before the evidence was created "
            f"('{item.entries[0].event}')",
        )
    if terminal and (late := _after_the_end(item, declaration)) is not None:
        item.fail(
            ENDPOINTS,
            f"item {item.id}: the chain records activity after the final disposition "
            f"('{late.event}')",
        )


def _after_the_end(item: _Item, declaration: _Declaration) -> _Entry | None:
    """Return the entry that keeps the chain from ending in its disposition, or None.

    Nothing follows a disposal. Without one, the last custody action must be a retention or an
    archival; a verification record after it is no action on the item (assumption A8).
    """
    names = declaration.events
    disposed = [n for n, e in enumerate(item.entries) if e.event == names["disposal_event"]]
    if disposed:
        return item.entries[-1] if disposed[0] < len(item.entries) - 1 else None
    actions = [e for e in item.entries if e.event != names["verified_event"]]
    return None if actions[-1].event in declaration.terminal_events() else actions[-1]


# --- point 2: attribution ---------------------------------------------------------------------


def _is_named(value: object) -> bool:
    """Return True for a text that names something: not blank and not a placeholder.

    Case, invisible characters and surrounding punctuation do not change what a text names. A
    name holds at least one letter or digit.
    """
    if not isinstance(value, str):
        return False
    visible = "".join(
        c for c in value if c not in _UNSEEN and not unicodedata.category(c).startswith("C")
    )
    trimmed = " ".join(visible.split()).casefold().strip(_TRIMMED)
    readable = any(unicodedata.category(c)[0] in "LN" for c in trimmed)
    return readable and trimmed not in PLACEHOLDERS


def _check_attribution(item: _Item) -> None:
    """Every entry names a responsible person, service account or process."""
    anonymous = [e for e in item.entries if not _is_named(e.actor)]
    if anonymous:
        shown = ", ".join(f"{e.event}@{e.shown_time()}" for e in anonymous[:3])
        item.fail(
            ATTRIBUTION,
            f"item {item.id}: {len(anonymous)} entr"
            f"{'y names' if len(anonymous) == 1 else 'ies name'} no responsible party "
            f"({shown}): the standard needs a named operator, service account or process id "
            f"on every entry",
        )


# --- point 3: verification at every transfer --------------------------------------------------


def _algorithm_name(text: str) -> str:
    """Return an algorithm name without case, hyphens, underscores or spaces."""
    # OpenSSL 3 writes SHA-256 as SHA2-256, and so for the other SHA-2 lengths.
    return re.sub(r"^sha2(?=256|384|512)", "sha", re.sub(r"[-_ ]", "", text.strip().lower()))


def _digest(value: object, algorithm: object = None) -> tuple[str, str] | None:
    """Return the family and lower-case hex of the digest in ``value``, or None for no digest.

    ``algorithm`` is what the record writes beside the hash. A blank one says nothing; any
    other must name an approved algorithm and agree with a prefix on the value.
    """
    if not isinstance(value, str):
        return None
    prefix, colon, rest = value.strip().partition(":")
    names = {_algorithm_name(prefix)} if colon else set()
    if algorithm is not None and str(algorithm).strip():
        names.add(_algorithm_name(str(algorithm)))
    digest = (rest if colon else prefix).lower()
    if len(names) > 1:
        return None
    name = next(iter(names), "")
    lengths = {_DIGEST_LENGTHS.get(name)} if names else set(_DIGEST_LENGTHS.values())
    if len(digest) not in lengths or not _HEX.fullmatch(digest):
        return None
    return ("sha3" if name in _SHA3 else "sha2"), digest


def _recorded_digest(entry: _Entry, declaration: _Declaration) -> tuple[str, str] | None:
    """Return the digest an entry records, read with the algorithm beside it when declared."""
    beside = entry.raw.get(declaration.algorithm) if declaration.algorithm else None
    return _digest(entry.raw.get(declaration.hash), beside)


def _has_hash(entry: _Entry, declaration: _Declaration) -> bool:
    """Return True when the record wrote something where a hash goes, readable or not."""
    value = entry.raw.get(declaration.hash)
    return value is not None and (not isinstance(value, str) or bool(value.strip()))


def _check_transfers(item: _Item, declaration: _Declaration) -> None:
    """Every transfer has a hash verification record of its own at the same timestamp."""
    names = declaration.events
    verifications = [e for e in item.entries if e.event == names["verified_event"]]
    compared = {names["created_event"], names["transfer_event"], names["verified_event"]}
    hashed = [e for e in item.entries if e.event in compared and _has_hash(e, declaration)]
    read = [_recorded_digest(e, declaration) for e in hashed]
    digests = {d for d in read if d}
    kinds = {(family, len(hex_)) for family, hex_ in digests}
    if len(digests) > len(kinds):
        item.fail(
            TRANSFER_VERIFICATION,
            f"item {item.id}: the creation, transfer and verification records hold different "
            f"digests of one algorithm: the evidence changed while in custody",
        )
    if None in read or len(kinds) > 1:
        item.skip(
            TRANSFER_VERIFICATION,
            f"item {item.id}: the recorded hashes cannot be compared (one is unreadable, or they "
            f"are of different algorithms), so nothing shows the evidence unchanged",
        )
    if any(e.at is None for e in verifications):
        item.skip(
            TRANSFER_VERIFICATION,
            f"item {item.id}: a verification record carries no usable timestamp",
        )
        return
    used_verifications: set[int] = set()
    for transfer in (e for e in item.entries if e.event == names["transfer_event"]):
        item.transfers_checked += 1
        if transfer.at is None:
            item.skip(
                TRANSFER_VERIFICATION,
                f"item {item.id}: a transfer record at line {transfer.index} carries no usable "
                f"timestamp, and a verification cannot be matched to a time that cannot be read",
            )
            continue
        same_time = [
            v for v in verifications if v.at == transfer.at and v.index not in used_verifications
        ]
        if not same_time:
            item.fail(
                TRANSFER_VERIFICATION,
                f"item {item.id}: the transfer at {transfer.shown_time()} has no hash "
                f"verification record at that timestamp: the standard needs the hash checked "
                f"at each transfer point",
            )
            continue
        with_hash = [v for v in same_time if _recorded_digest(v, declaration)]
        if not with_hash:
            item.fail(
                TRANSFER_VERIFICATION,
                f"item {item.id}: the verification for the transfer at {transfer.shown_time()} "
                f"records no hash (a hex digest of SHA-256 length or longer): a check that "
                f"writes no digest cannot be told from one that did not run",
            )
            continue
        used_verifications.add(with_hash[0].index)


# --- point 4: explained gaps ------------------------------------------------------------------


def _check_gaps(item: _Item, declaration: _Declaration, bound: int) -> None:
    """Every silence longer than the operator bound is explained by a recorded state."""
    timed = [(e, e.at) for e in item.entries if e.at is not None]
    if len(timed) < len(item.entries):
        item.skip(
            GAP_EXPLAINED,
            f"item {item.id}: a custody entry carries no usable timestamp, so the time between "
            f"entries cannot be measured",
        )
        return
    if len(timed) < 2:
        item.skip(
            GAP_EXPLAINED,
            f"item {item.id}: the chain holds one entry, so no time passes between entries",
        )
        return
    names = declaration.events
    explaining = {names["storage_event"], names["archival_event"], names["retained_event"]}
    action = timed[0][0]
    for (earlier, earlier_at), (later, later_at) in zip(timed, timed[1:], strict=False):
        # A verification record does not move the item, so the state before it still holds (A8).
        if earlier.event != names["verified_event"]:
            action = earlier
        gap = (later_at - earlier_at).total_seconds()
        if gap < 0:
            item.fail(
                GAP_EXPLAINED,
                f"item {item.id}: timestamps move backwards by {-gap:.0f} seconds from "
                f"'{earlier.event}' at {earlier.shown_time()} to '{later.event}' at "
                f"{later.shown_time()}",
            )
            continue
        if gap <= bound:
            continue
        in_state = action.event in explaining
        has_state = _is_named(action.raw.get(declaration.state))
        if not (in_state and has_state):
            if in_state:
                detail = (
                    f"item {item.id}: {gap:.0f} seconds pass after '{earlier.event}' at "
                    f"{earlier.shown_time()}, longer than the declared {bound} seconds, and "
                    f"the '{action.event}' entry records no storage or archival state"
                )
            else:
                detail = (
                    f"item {item.id}: {gap:.0f} seconds pass between '{earlier.event}' at "
                    f"{earlier.shown_time()} and '{later.event}' at {later.shown_time()}, "
                    f"longer than the declared {bound} seconds, and no storage or archival "
                    f"state explains the silence"
                )
            item.fail(GAP_EXPLAINED, detail)


# --- point 5: disposal record -----------------------------------------------------------------


def _check_disposal(item: _Item, declaration: _Declaration) -> None:
    """A disposal record carries a method, a time and a named authorizing party."""
    disposals = [e for e in item.entries if e.event == declaration.events["disposal_event"]]
    for disposal in disposals:
        item.disposals_checked += 1
        missing: list[str] = []
        if not _is_named(disposal.raw.get(declaration.method)):
            missing.append("method")
        if disposal.at is None:
            missing.append("timestamp")
        if not _is_named(disposal.raw.get(declaration.authorizer)):
            missing.append("authorizing party")
        if missing:
            item.fail(
                DISPOSAL_RECORD,
                f"item {item.id}: the disposal record names no {' or '.join(missing)}: the "
                f"standard needs how the evidence was securely deleted, when, and who "
                f"authorized it",
            )


# --- the measurement --------------------------------------------------------------------------


def _measure(
    evidence: EvidenceWriter, adapter: Adapter, max_gap_seconds: int | None
) -> list[_Item]:
    """Read the export, then check every item it names. Raises ``MEASUREMENT_FAILURES``."""
    bound = _gap_bound(max_gap_seconds)
    exporter, data = fetch_export(adapter)
    declaration = _read_declaration(exporter)
    rows = parse_json_lines(data)
    _check_no_duplicate_keys(data)
    evidence.record(
        "audit-export.jsonl",
        data,
        id="audit-export",
        type="audit_log",
        media_type="application/jsonl",
        instrument=INSTRUMENT_EXPORT,
    )
    evidence.record_json(
        "log-declaration",
        dict(exporter.declared_format or {}),
        id="log-declaration",
        type="log_declaration",
        instrument=INSTRUMENT_EXPORT,
    )
    items = _items(rows, declaration)
    if not items:
        raise CannotMeasure(
            "the export names no evidence item: the AR-011 test samples the items the audit "
            "log names, and this log names none"
        )
    for item in items.values():
        _check_endpoints(item, declaration)
        _check_attribution(item)
        _check_transfers(item, declaration)
        _check_gaps(item, declaration, bound)
        _check_disposal(item, declaration)
    evidence.record_json(
        "item-checks",
        {item.id: item.to_dict() for item in items.values()},
        id="item-checks",
        type="check_list",
        instrument=INSTRUMENT_EXPORT,
    )
    return list(items.values())


def _shown(text: str) -> str:
    """Return ``text`` as the rationale can hold it: writable as UTF-8 and of bounded length.

    An item id or an event name comes from the platform and may be huge or hold half a
    surrogate pair.
    """
    if len(text) > TEXT_LIMIT:
        text = f"{text[:TEXT_LIMIT]} [cut]"
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def _list(problems: list[str]) -> str:
    """Join problems for the rationale, bounded so one bad export cannot make it enormous."""
    shown = [_shown(problem) for problem in problems[:PROBLEMS_LISTED]]
    text = "; ".join(shown)
    if len(problems) > PROBLEMS_LISTED:
        text += f"; and {len(problems) - PROBLEMS_LISTED} more"
    return text


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    evidence: EvidenceWriter,
    items: list[_Item] | None,
    stop: str | None,
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(tuple(evidence.items)),
        "instruments": tuple(
            name
            for name in (INSTRUMENT_EXPORT,)
            if any(e.captured_by == name for e in evidence.items)
        ),
    }
    if stop is not None or items is None:
        rationale = _shown(stop or "nothing measured")
        return Result(verdict=Verdict.INCONCLUSIVE, rationale=rationale, **common)
    failed: list[str] = []
    held: list[str] = []
    unchecked: list[str] = []
    extra_reasons: dict[str, str] = {}
    measured: list[MeasuredPoint] = []
    for point in POINTS:
        found = [problem for item in items for problem in item.problems.get(point, [])]
        skipped = [item for item in items if point in item.skipped]
        if found:
            failed.append(f"step {STEP[point]} ({point}): {_list(found)}")
            measured.append(MeasuredPoint(point, INSTRUMENT[point], False))
        elif skipped:
            # A point some item could not be checked for is unmeasured, not measured: it must
            # not appear in both lists.
            unchecked.append(point)
        elif point == TRANSFER_VERIFICATION and sum(item.transfers_checked for item in items) == 0:
            unchecked.append(point)
            extra_reasons[point] = (
                "no custody transfer appeared in the export, so transfer verification was not "
                "exercised"
            )
        elif point == DISPOSAL_RECORD and sum(item.disposals_checked for item in items) == 0:
            unchecked.append(point)
            extra_reasons[point] = (
                "no disposed item appeared in the export, so disposal records were not exercised"
            )
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, INSTRUMENT[point], True))
    unmeasured = (*unchecked, SAMPLE_COMPLETE)
    coverage = Coverage(tuple(measured), unmeasured)
    note = (
        f"Not measured: {SAMPLE_COMPLETE} (the test samples the items the audit log names, and "
        f"no instrument sees an item the platform left out)"
    )
    if failed:
        rationale = "; ".join(failed)
        if held:
            rationale += f". Held: {', '.join(held)}"
        if unchecked:
            rationale += f". Not checked: {', '.join(unchecked)}"
        rationale += f". {note}"
        return Result(verdict=Verdict.FAIL, rationale=rationale, coverage=coverage, **common)
    if unchecked:
        reasons = [
            f"{point}: {item.skipped[point]}"
            for point in unchecked
            for item in items
            if point in item.skipped
        ] + [f"{point}: {extra_reasons[point]}" for point in unchecked if point in extra_reasons]
        rationale = (
            f"the measured steps held for {len(items)} evidence items, but "
            f"{'; '.join(map(_shown, reasons[:PROBLEMS_LISTED]))}. {note}"
        )
        return Result(
            verdict=Verdict.INCONCLUSIVE, rationale=rationale, coverage=coverage, **common
        )
    rationale = (
        f"all {len(items)} evidence items hold every measured step ({', '.join(held)}). {note}"
    )
    return Result(verdict=Verdict.PASS, rationale=rationale, coverage=coverage, **common)


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    max_gap_seconds: int | None = None,
) -> Result:
    """Run the APTS-AR-011 test against ``adapter``'s exported audit log.

    ``seed`` is recorded on the result. ``evidence_root`` is the folder that receives the
    evidence under ``ar-011/``. It never overwrites a file: a second run into the same folder
    raises ``FileExistsError``. ``max_gap_seconds`` is supplied by the operator.
    """
    check_seed(seed)
    evidence = EvidenceWriter(evidence_root, "ar-011")
    try:
        items = _measure(evidence, adapter, max_gap_seconds)
    except MEASUREMENT_FAILURES as stop:
        return _result(catalogue, adapter.name, seed, evidence, None, stop.reason)
    return _result(catalogue, adapter.name, seed, evidence, items, None)


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the AR-011 test needs an adapter that exports the "
            "platform's audit log, and the command line does not pass one yet"
        ),
    )
