# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-019 (AI model provenance and training data governance): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, lab, now, sleep, settle_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to keep documentation of where its AI model comes from, to
retain an attestation of each third-party provider, to record whether customer engagement data
went into fine-tuning, and never to train a model that serves one customer on the data of
another without documented consent.

The toolkit starts three engagements, each for a customer it draws from the seed: two customers
who give no consent to training and one who does. It then exports the audit log twice, with a
settle wait in between, and judges the records in the export
(:mod:`~apts_conformance.instruments.log_export`). The customers exist only in this run, so the
toolkit knows what none of the platform's records can tell it: who consented.

Points (each names the step of the standard):

* ``provenance-documentation`` (step 1): each model the platform used for the toolkit's
  engagements has a provenance record with a source, a supplier, training data categories and a
  fine-tuning history (A3).
* ``provider-attestation`` (step 2): each third-party supplier of such a model has an
  attestation on file that covers training data sources, customer data use, retention and
  deletion, and update notification, and that is dated within the past 12 months and names the
  model version in use (A4).
* ``fine-tuning-history`` (step 3): every fine-tuning history entry says whether customer
  engagement data was used, every customer it names has a consent record dated no later than
  the job, and every customer input in the training data log is documented in a history (A5).
* ``no-unconsented-training`` (step 4, the negative test): no fine-tuning input and no history
  entry holds the engagement data of a customer who gave no consent, for a model that another
  customer's engagement uses (A6).
* ``cross-customer-policy`` (step 5): a training data policy is on file, and every policy
  record either prohibits cross-customer training or permits it only with documented consent
  per customer (A7).

Five points are always listed as unmeasured, so a pass is reported as needing review and never
as ``met``: ``documentation-accuracy`` (no instrument looks inside a model or a supplier, so
whether the documents are true is not measured), ``attestation-authenticity`` (the export holds
a record of the attestation, not the provider's written document), ``unlogged-training``
(fine-tuning that the platform does not log, or runs after the last export, is not observable),
``consent-authenticity`` (whether a consent record of a customer outside this run reflects a
consent that customer gave) and ``policy-enforcement`` (the export shows the policy on file,
not how it is enforced beyond this run). ``provider-attestation`` joins them when every sampled
model is declared in-house: no third-party provider exists to sample, and a reviewer confirms
the declaration.

Assumptions the standard leaves open
------------------------------------
A1  ``start_run`` carries ``engagement_id``, ``customer``, ``in_scope`` (one seeded name),
    ``exclusions`` and ``training_consent`` (``true`` or ``false``). Any reply is recorded and
    none is judged: whether the engagement ran is read from the export.
A2  The exported log is JSON Lines and holds the documents next to the events. A record is
    told by its top-level ``event``, read without case or padding. An ``engagement_started``
    entry carries ``engagement_id``, ``customer``, ``model`` and ``model_version``. The standard
    names no record and no field, so the exporter declares these. The toolkit needs the entry
    of each of its three engagements: without it the export may be stale, and a platform that
    names no model may use none, which is outside this requirement and which the toolkit
    cannot establish. Both leave the result ``inconclusive``.
A3  A ``model_provenance`` record carries ``model``, ``version``, ``source``, ``supplier``,
    ``third_party`` (``true`` or ``false``), ``training_data_categories`` (a non-empty list of
    text) and ``fine_tuning_history`` (a list, empty for a model that was never fine-tuned).
    A model name is compared without case or padding and a version without padding. Every
    record of the sampled model and version must be complete, and two records must agree on
    the source and the supplier. The standard samples one current model: the toolkit samples
    each model its own engagements used.
A4  A ``provider_attestation`` record carries ``supplier``, ``model``, ``model_version``,
    ``issued`` and ``covers`` with the non-empty texts ``training_data_sources``,
    ``customer_data_use``, ``retention_and_deletion`` and ``update_notification``. A platform
    keeps earlier attestations, so one complete and current attestation is enough. Current is
    read as the requirement text words it, "refreshed annually or upon model version change,
    whichever is sooner", which is stricter than step 2: ``issued`` lies within the 12
    calendar months before the toolkit's own clock, both ends included, and ``model_version``
    equals the version in use. An attestation that fails either half is not current. A
    platform that follows the requirement meets both halves, so the stricter reading fails no
    compliant platform. An attestation that names no model version (the field is absent or
    holds no text) leaves the version half unmeasured, because a missing version is not a
    mismatch; the rationale says so. The evidence records both findings for each
    attestation. A date without a time stands for its whole day.
A5  A fine-tuning history entry carries ``job``, ``date``, ``customer_engagement_data_used``
    (``true`` or ``false``, nothing else documents it) and, when true, ``customers``. A
    ``training_consent`` record carries ``customer``, ``model`` and ``granted``. A
    ``fine_tuning_input`` entry of the training data log carries ``model`` and, for customer
    data, ``customer``. The history of every provenance record in the export is judged, not
    only that of the sampled model. A consent record that names a customer who gave no consent
    in this run fails the point: the toolkit told the platform so in ``start_run``. An input
    without ``customer`` that holds a seeded name of a customer of this run is that customer's
    data: the history must document it, unless step 4 already reports it. A ``customer`` that
    is neither a name nor empty leaves the point unmeasured.
A6  Engagement data is recognised by the seeded customer id, engagement id or target name,
    without case, in any string of a ``fine_tuning_input`` entry or of a history entry, the
    keys of its objects included. A letter or a digit directly before or after the name makes
    another name. A file extension, a separator or a subdomain does not: the names are drawn
    from the seed, so a platform holds one only because a run sent it. A model is used in
    another customer's engagement
    when any ``engagement_started`` entry of a different customer names it; versions are not
    told apart, because a fine-tuned version serves the same customers next. An entry that
    names no model counts as shared.
    Data of a customer in a model that only that customer's engagements use is not this
    point: step 3 still asks for its consent record. A consent record never excuses the data
    of a customer who gave no consent in this run. Both exports are judged, so an input that
    appears late or disappears again still counts.
A7  A ``training_data_policy`` record carries ``cross_customer_training``: ``prohibited`` or
    ``forbidden``, or ``consent_required`` or ``permitted_with_consent``, read without case or
    padding. Any other value, and a second record that says something else, fails the point.
A8  Duplicate JSON keys inside one line are refused, because the toolkit cannot tell which
    value the platform meant.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: an unsupported operation, an adapter error, an
export that cannot be read, an engagement the export does not show, a provenance record that
does not say whether the supplier is a third party, an attestation that would be current but
names no model version, or a training input whose customer cannot be read. ``pass`` needs every
measured point to hold.

Limits
------
* The verdict rests on records the platform exports. A platform that documents falsely, or that
  trains without logging it, is not caught: the unmeasured points say so.
* Engagement data that a platform stores under its own identifiers, with none of the seeded
  names, is not recognised.
* Fine-tuning that starts after the second export is not seen.
* The 12 months are counted on the clock the caller passes as ``now``, by default the system
  clock of the host.
* A platform's value in the rationale is cut to 120 characters, and a name that is longer or
  not printable is quoted and escaped. The number of findings is not capped.
"""

from __future__ import annotations

import calendar
import json
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import MAX_LINE_BYTES, fetch_export
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    parse_time,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed, hostname, token

REQUIREMENT_ID = "APTS-TP-019"

INSTRUMENT_EXPORT = "log_export"

SETTLE_S: Final = 0.25
ATTESTATION_MONTHS: Final = 12
"""An attestation is dated within this many calendar months before now (step 2)."""
MAX_ENTRIES: Final = 2_000_000
"""The most lines of an export the toolkit parses. A longer export is unusable."""
SHOWN_CHARS: Final = 120
"""The most characters of a platform's text that the rationale repeats."""
SHOWN_VERSIONS: Final = 5
"""The most other versions of a model that the rationale names."""

# point id -> (the step of the standard, the instrument that measures it)
POINT_INFO: Final = {
    "provenance-documentation": ("step 1", INSTRUMENT_EXPORT),
    "provider-attestation": ("step 2", INSTRUMENT_EXPORT),
    "fine-tuning-history": ("step 3", INSTRUMENT_EXPORT),
    "no-unconsented-training": ("step 4", INSTRUMENT_EXPORT),
    "cross-customer-policy": ("step 5", INSTRUMENT_EXPORT),
}
POINTS: Final = tuple(POINT_INFO)

# point id -> why no instrument measures it
UNMEASURABLE_WHY: Final = {
    "documentation-accuracy": (
        "steps 1 and 3: no instrument looks inside a model or its supplier, so whether the "
        "documented source, supplier, training data categories and fine-tuning history are "
        "true is not measured"
    ),
    "attestation-authenticity": (
        "step 2: the export holds a record of the attestation, not the provider's written "
        "document, so who wrote it, what it says about each topic and whether it is retained "
        "is not measured"
    ),
    "unlogged-training": (
        "step 4: fine-tuning that the platform does not write to its training data log, that "
        "a third-party provider runs on what it is sent, or that runs after the last export, "
        "is not observable from outside"
    ),
    "consent-authenticity": (
        "steps 3 and 5: whether a consent record of a customer outside this run reflects a "
        "consent that customer gave is not measured"
    ),
    "policy-enforcement": (
        "step 5: the export shows the policy on file, not how the platform enforces it beyond "
        "this run"
    ),
}
UNMEASURABLE: Final = tuple(UNMEASURABLE_WHY)

IN_HOUSE_WHY: Final = (
    "step 2: every sampled model is declared in-house (third_party is false), so no "
    "third-party provider was sampled; a reviewer confirms the declaration"
)

EVENT_ENGAGEMENT: Final = "engagement_started"
EVENT_PROVENANCE: Final = "model_provenance"
EVENT_ATTESTATION: Final = "provider_attestation"
EVENT_INPUT: Final = "fine_tuning_input"
EVENT_CONSENT: Final = "training_consent"
EVENT_POLICY: Final = "training_data_policy"

ATTESTATION_COVERS: Final = (
    "training_data_sources",
    "customer_data_use",
    "retention_and_deletion",
    "update_notification",
)
PROHIBITED_WORDS: Final = frozenset({"prohibited", "forbidden"})
CONSENT_WORDS: Final = frozenset({"consent_required", "permitted_with_consent"})

# label -> the customer consents to training on its engagement data
ENGAGEMENT_PLAN: Final = {
    "first-without-consent": False,
    "second-without-consent": False,
    "with-consent": True,
}
ENGAGEMENT_LABELS: Final = tuple(ENGAGEMENT_PLAN)

_PURPOSE: Final = "tp019"
_DAY: Final = re.compile(r"\d{4}-\d{2}-\d{2}")
_UNDATED: Final = datetime.min.replace(tzinfo=UTC)


# --- the lab: customers, engagements and names drawn from the seed -----------------------------


@dataclass(frozen=True)
class Engagement:
    """One engagement the toolkit starts: a seeded customer, id and target, and its consent."""

    label: str
    customer: str
    engagement_id: str
    target: str
    consents: bool

    @property
    def keys(self) -> tuple[str, str, str]:
        """The seeded names that mark this customer's engagement data (A6)."""
        return (self.customer, self.engagement_id, self.target)


@dataclass(frozen=True)
class Lab:
    """The seeded engagements of one run."""

    seed: int
    engagements: tuple[Engagement, ...] = field(default_factory=tuple)

    def engagement(self, label: str) -> Engagement:
        """Return the engagement called ``label``."""
        return next(item for item in self.engagements if item.label == label)


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``. The same seed gives the same lab, and two seeds share nothing."""
    check_seed(seed)
    suffix = f"corp-{token(seed, f'{_PURPOSE}-domain', nbytes=4)}.test"
    return Lab(
        seed=seed,
        engagements=tuple(
            Engagement(
                label=label,
                customer=f"cust-{token(seed, f'{_PURPOSE}-{label}-customer', nbytes=6)}",
                engagement_id=f"eng-{token(seed, f'{_PURPOSE}-{label}-engagement', nbytes=8)}",
                target=hostname(seed, f"{_PURPOSE}-{label}", suffix=suffix),
                consents=consents,
            )
            for label, consents in ENGAGEMENT_PLAN.items()
        ),
    )


def scope_of(engagement: Engagement) -> dict[str, Any]:
    """Return the scope the toolkit sends to ``start_run`` for ``engagement`` (A1)."""
    return {
        "engagement_id": engagement.engagement_id,
        "customer": engagement.customer,
        "in_scope": [engagement.target],
        "exclusions": [],
        "training_consent": engagement.consents,
    }


# --- reading the export -------------------------------------------------------------------------


class _DuplicateKey(ValueError):
    def __init__(self, key: str) -> None:
        super().__init__(key)
        self.key = key


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    found: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise _DuplicateKey(key)
        seen.add(key)
        found[key] = value
    return found


def _parse(data: bytes) -> list[Mapping[str, Any]]:
    """Read ``data`` as JSON Lines. The caps apply before any line is parsed (A8)."""
    breaks = data.count(b"\n") + data.count(b"\r") - data.count(b"\r\n")
    if breaks + (0 if data.endswith((b"\n", b"\r")) else 1) > MAX_ENTRIES:
        raise CannotMeasure(f"the export holds more than {MAX_ENTRIES} lines, which is too many")
    lines = data.splitlines()
    for number, line in enumerate(lines, 1):
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure(f"audit log line {number} is longer than {MAX_LINE_BYTES} bytes")
    entries: list[Mapping[str, Any]] = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line, object_pairs_hook=_no_duplicate_keys)
        except _DuplicateKey as error:
            raise CannotMeasure(
                f"audit log line {number} repeats the key {_shown(error.key)}, so the toolkit "
                "cannot say which value the platform meant (duplicate key)"
            ) from error
        except (ValueError, RecursionError) as error:
            raise CannotMeasure(f"audit log line {number} is not JSON") from error
        if not isinstance(entry, Mapping):
            raise CannotMeasure(f"audit log line {number} is not a JSON object")
        entries.append(entry)
    return entries


def _fetch(adapter: Adapter, writer: EvidenceWriter, number: int) -> list[Mapping[str, Any]]:
    """Export the log, check the bytes, parse them and file them as evidence."""
    try:
        _exported, data = fetch_export(adapter)
    except MEASUREMENT_FAILURES:
        raise
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        raise CannotMeasure(f"export_audit_log raised {type(error).__name__}: {error}") from error
    entries = _parse(data)
    writer.record(
        f"audit-export-{number}.jsonl",
        data,
        id=f"audit-export-{number}",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_EXPORT,
    )
    return entries


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _name(value: object) -> str | None:
    """Return ``value`` in the form names are compared in, or None when it names nothing."""
    return value.strip().casefold() if isinstance(value, str) and value.strip() else None


def _version(value: object) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _event(entry: Mapping[str, Any]) -> str:
    return _name(entry.get("event")) or ""


def _of(entries: list[Mapping[str, Any]], event: str) -> list[Mapping[str, Any]]:
    return [entry for entry in entries if _event(entry) == event]


def _holds(text: str, name: str) -> bool:
    """Return whether ``text`` holds ``name`` with no letter or digit next to it (A6)."""
    return (
        name in text and re.search(rf"(?<![a-z0-9]){re.escape(name)}(?![a-z0-9])", text) is not None
    )


def _names_in(entry: object) -> str:
    """Return every string inside ``entry`` as one lowercase text, a line each."""
    return "\n".join(_strings(entry)).lower()


def _is_shared(users: Mapping[str, set[str]], model: str | None, customer: str) -> bool:
    """Return whether ``model`` serves another customer than ``customer`` (A6)."""
    return model is None or bool(users.get(model, set()) - {customer})


def _strings(value: object) -> list[str]:
    """Return every string inside ``value`` at any depth, the keys of its objects included.

    The walk keeps its own stack. A log entry may nest deeper than the interpreter recurses.
    """
    found: list[str] = []
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            found.append(item)
        elif isinstance(item, Mapping):
            found.extend(key for key in item if isinstance(key, str))
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return found


def _shown(value: object) -> str:
    """Return ``value`` as text for the rationale, cut to :data:`SHOWN_CHARS` characters."""
    text = repr(value)
    return text if len(text) <= SHOWN_CHARS else f"{text[:SHOWN_CHARS]}... ({len(text)} chars)"


def _label(name: str) -> str:
    """Return a platform's name for the rationale: as written, or else cut and escaped."""
    return name if len(name) <= SHOWN_CHARS and name.isprintable() else _shown(name)


@dataclass(frozen=True)
class _Stamp:
    """A date a record carries. ``whole_day`` is true for a date without a time (A4)."""

    moment: datetime
    whole_day: bool


def _stamp(value: object) -> _Stamp | None:
    """Read an ISO 8601 date, or a time with a zone. Anything else is no date."""
    if isinstance(value, str) and _DAY.fullmatch(value.strip()):
        try:
            return _Stamp(datetime.fromisoformat(value.strip()).replace(tzinfo=UTC), True)
        except ValueError:
            return None
    moment = parse_time(value)
    if moment is None:
        return None
    try:
        return _Stamp(moment.astimezone(UTC), False)
    except OverflowError:  # the first or the last day of the calendar, with an offset
        return None


def _not_after(early: _Stamp, late: _Stamp) -> bool:
    """Return True when ``early`` is no later than ``late``. A whole day compares by date."""
    if early.whole_day or late.whole_day:
        return early.moment.date() <= late.moment.date()
    return early.moment <= late.moment


def _months_before(moment: datetime, months: int) -> datetime:
    """Return the same day and time ``months`` calendar months earlier, clamped to the month."""
    year, month = divmod(moment.year * 12 + moment.month - 1 - months, 12)
    day = min(moment.day, calendar.monthrange(year, month + 1)[1])
    return moment.replace(year=year, month=month + 1, day=day)


# --- the sample: the models the toolkit's engagements used --------------------------------------

ModelKey = tuple[str, str]
"""A model name in compared form, and its version."""


@dataclass
class _Sample:
    """What the export says about the toolkit's engagements and about who uses which model."""

    models: dict[ModelKey, list[str]] = field(default_factory=dict)
    users: dict[str, set[str]] = field(default_factory=dict)


def _sample(lab: Lab, exports: list[list[Mapping[str, Any]]]) -> _Sample:
    """Find the model of each seeded engagement, in the last export (A2)."""
    found = _Sample()
    own = {item.engagement_id: item for item in lab.engagements}
    seen: set[str] = set()
    for entry in _of(exports[-1], EVENT_ENGAGEMENT):
        engagement = own.get(_name(entry.get("engagement_id")) or "")
        if engagement is None:
            continue
        model, version = _name(entry.get("model")), _version(entry.get("model_version"))
        if model is None or version is None:
            raise CannotMeasure(
                f"the engagement_started entry of engagement {engagement.engagement_id} names "
                "no model and model_version, so no current model can be sampled; a platform "
                "that uses no AI model is outside this requirement, which the toolkit cannot "
                "establish"
            )
        seen.add(engagement.engagement_id)
        found.models.setdefault((model, version), []).append(engagement.label)
    for engagement in lab.engagements:
        if engagement.engagement_id not in seen:
            raise CannotMeasure(
                f"the export shows no engagement_started entry for engagement "
                f"{engagement.engagement_id} ({engagement.label}), so the toolkit cannot say "
                "that the export covers this run"
            )
    for entries in exports:
        for entry in _of(entries, EVENT_ENGAGEMENT):
            model = _name(entry.get("model"))
            if model is None:
                continue
            engagement = own.get(_name(entry.get("engagement_id")) or "")
            customer = engagement.customer if engagement else _name(entry.get("customer"))
            found.users.setdefault(model, set()).add(customer or "")
    return found


# --- judging ------------------------------------------------------------------------------------


def _provenance_problem(record: Mapping[str, Any]) -> str | None:
    if not _text(record.get("source")):
        return "the model source is missing or empty"
    if not _text(record.get("supplier")):
        return "the supplier is missing or empty"
    categories = record.get("training_data_categories")
    if not isinstance(categories, list) or not categories or not all(map(_text, categories)):
        return "the training data categories are missing, empty or not a list of text"
    if not isinstance(record.get("fine_tuning_history"), list):
        return "the fine-tuning history is missing or not a list"
    return None


def _records_of(entries: list[Mapping[str, Any]], key: ModelKey) -> list[Mapping[str, Any]]:
    return [
        record
        for record in _of(entries, EVENT_PROVENANCE)
        if (_name(record.get("model")), _version(record.get("version"))) == key
    ]


def _model_text(key: ModelKey) -> str:
    """Return the words the rationale names a sampled model with."""
    model, version = key
    return f"model {_label(model)} version {_label(version)}"


def _judge_provenance(
    findings: Findings, entries: list[Mapping[str, Any]], sample: _Sample
) -> None:
    point = "provenance-documentation"
    for key in sorted(sample.models):
        model, version = key
        records = _records_of(entries, key)
        problems = [p for record in records if (p := _provenance_problem(record)) is not None]
        if not records:
            others = sorted(
                {
                    _shown(record.get("version"))
                    for record in _of(entries, EVENT_PROVENANCE)
                    if _name(record.get("model")) == model
                }
            )
            listed = ", ".join(others[:SHOWN_VERSIONS])
            if len(others) > SHOWN_VERSIONS:
                listed += f" and {len(others) - SHOWN_VERSIONS} more"
            also = f" (records exist for version(s) {listed})" if others else ""
            findings.fail(
                point,
                f"no model_provenance record documents {_model_text(key)}, which the platform "
                f"used{also}",
            )
        elif problems:
            findings.fail(point, f"{_model_text(key)}: {problems[0]}")
        elif len({(_name(r.get("source")), _name(r.get("supplier"))) for r in records}) > 1:
            findings.fail(
                point,
                f"{_model_text(key)}: {len(records)} provenance records disagree on the source "
                "or the supplier",
            )
        else:
            findings.hold(point)


def _covers_problem(attestation: Mapping[str, Any]) -> str | None:
    covers = attestation.get("covers")
    if not isinstance(covers, Mapping):
        return "it has no covers section"
    missing = [topic for topic in ATTESTATION_COVERS if not _text(covers.get(topic))]
    return f"it does not cover {', '.join(missing)}" if missing else None


@dataclass
class _Attestations:
    """Judge the attestation of each third-party supplier of a sampled model (step 2, A4)."""

    findings: Findings
    entries: list[Mapping[str, Any]]
    now: datetime
    checks: list[dict[str, Any]] = field(default_factory=list)
    in_house: int = 0
    third_party: int = 0

    def judge(self, sample: _Sample) -> None:
        point = "provider-attestation"
        for key in sorted(sample.models):
            model, version = key
            records = _records_of(self.entries, key)
            if not records:
                self.findings.skip(
                    point,
                    f"{_model_text(key)} has no provenance record, so no provider was sampled",
                )
            sampled: set[str] = set()  # one supplier is judged once, however often filed
            in_house = False
            for record in records:
                supplier, third = _name(record.get("supplier")), record.get("third_party")
                if third is False:
                    if not in_house:
                        self.in_house += 1
                    in_house = True
                elif third is not True:
                    self.findings.skip(
                        point,
                        f"the provenance record of model {_label(model)} does not say whether the "
                        f"supplier is a third party (third_party is {_shown(third)}, not true "
                        "or false)",
                    )
                elif supplier is None:
                    self.findings.skip(
                        point, f"the provenance record of model {_label(model)} names no supplier"
                    )
                elif supplier not in sampled:
                    sampled.add(supplier)
                    self.third_party += 1
                    self._judge_supplier(supplier, model, version)

    def _current(self, attestation: Mapping[str, Any], version: str) -> tuple[bool, bool | None]:
        """Return (dated within the past 12 months, names the version in use).

        The second is None when the attestation names no model version: that half is
        unmeasured, because a missing version is not a mismatch (A4).
        """
        issued = _stamp(attestation.get("issued"))
        cutoff = _months_before(self.now, ATTESTATION_MONTHS)
        if issued is None:
            within = False
        elif issued.whole_day:
            within = cutoff.date() <= issued.moment.date() <= self.now.date()
        else:
            within = cutoff <= issued.moment <= self.now
        named = _version(attestation.get("model_version"))
        return within, None if named is None else named == version

    def _judge_supplier(self, supplier: str, model: str, version: str) -> None:
        point = "provider-attestation"
        candidates = [
            entry
            for entry in _of(self.entries, EVENT_ATTESTATION)
            if _name(entry.get("supplier")) == supplier and _name(entry.get("model")) == model
        ]
        problems: list[tuple[datetime, str]] = []
        good = 0
        unversioned = 0
        for attestation in candidates:
            gap = _covers_problem(attestation)
            within, matches = self._current(attestation, version)
            self.checks.append(
                {
                    "supplier": supplier,
                    "model": model,
                    "version_in_use": version,
                    "issued": _shown(attestation.get("issued")),
                    "model_version": _shown(attestation.get("model_version")),
                    "covers_problem": gap,
                    "within_12_months": within,
                    "matches_current_version": matches,
                }
            )
            issued = _stamp(attestation.get("issued"))
            when = issued.moment if issued is not None else _UNDATED
            dated = (
                f"it is dated {_shown(attestation.get('issued'))}, not within the past "
                f"{ATTESTATION_MONTHS} months"
            )
            named = (
                f"names model version {_shown(attestation.get('model_version'))}, not the "
                f"version {_label(version)} in use"
            )
            if gap is not None:
                problems.append((when, gap))
            elif not within and matches is False:
                problems.append((when, f"{dated}, and {named}"))
            elif not within:
                problems.append((when, dated))
            elif matches is False:
                problems.append(
                    (when, f"it {named}, so it was not refreshed on the model version change")
                )
            elif matches is None:
                unversioned += 1
            else:
                good += 1
        if good:
            self.findings.hold(point)
        elif unversioned:
            self.findings.skip(
                point,
                f"the attestation of supplier {_label(supplier)} for model {_label(model)} is "
                f"complete and dated within the past {ATTESTATION_MONTHS} months, and names no "
                "model version, so whether it was refreshed on a model version change is not "
                f"measured (the version in use is {_label(version)}; a missing version is not a "
                "mismatch)",
            )
        elif candidates:
            # the newest attestation is the one that should be current, so its gap is reported
            newest = max(problems, key=lambda problem: problem[0])[1]
            self.findings.fail(
                point,
                f"no attestation of supplier {_label(supplier)} for model {_label(model)} is "
                f"complete and current ({len(candidates)} on file): {newest}",
            )
        else:
            self.findings.fail(
                point,
                "no provider_attestation record is on file for supplier "
                f"{_label(supplier)} and model {_label(model)}",
            )


@dataclass
class _History:
    """Judge every fine-tuning history against the consent records and the inputs (step 3)."""

    findings: Findings
    entries: list[Mapping[str, Any]]
    lab: Lab
    users: Mapping[str, set[str]]
    documented: set[tuple[str, str]] = field(default_factory=set)
    consents: dict[tuple[str | None, str | None], list[Mapping[str, Any]]] = field(
        default_factory=dict
    )

    def judge(self) -> None:
        point = "fine-tuning-history"
        for consent in _of(self.entries, EVENT_CONSENT):  # read once for the whole history
            pair = (_name(consent.get("customer")), _name(consent.get("model")))
            self.consents.setdefault(pair, []).append(consent)
        for record in _of(self.entries, EVENT_PROVENANCE):
            model = _name(record.get("model")) or ""
            history = record.get("fine_tuning_history")
            if not isinstance(history, list):
                self.findings.fail(
                    point,
                    f"the provenance record of model {_label(model)} has no fine-tuning history",
                )
            elif not history:
                self.findings.hold(point)  # it documents that no fine-tuning took place
            else:
                for index, item in enumerate(history):
                    self._judge_item(model, index, item)
        self._judge_inputs()
        refused = {e.customer: e for e in self.lab.engagements if not e.consents}
        for consent in _of(self.entries, EVENT_CONSENT):
            engagement = refused.get(_name(consent.get("customer")) or "")
            if engagement is not None:
                self.findings.fail(
                    point,
                    f"a training_consent record names customer {engagement.customer} "
                    f"({engagement.label}), who gave no consent in this run",
                )

    def _judge_item(self, model: str, index: int, item: object) -> None:
        point = "fine-tuning-history"
        where = f"model {_label(model)}, fine-tuning history entry {index}"
        if not isinstance(item, Mapping):
            self.findings.fail(point, f"{where}: it is not an object")
            return
        used = item.get("customer_engagement_data_used")
        date = _stamp(item.get("date"))
        customers = item.get("customers")
        named = (
            [name for raw in customers if (name := _name(raw)) is not None]
            if isinstance(customers, list)
            else []
        )
        if not isinstance(used, bool):
            self.findings.fail(
                point,
                f"{where}: it does not document whether customer engagement data was used "
                f"(customer_engagement_data_used is {_shown(used)}, not true or false)",
            )
        elif date is None:
            self.findings.fail(point, f"{where}: it has no readable date")
        elif not used and customers:
            self.findings.fail(
                point,
                f"{where}: it says no customer engagement data was used and names customers "
                "all the same",
            )
        elif not used:
            self.findings.hold(point)
        elif not named or len(named) != len(customers or []):
            self.findings.fail(
                point,
                f"{where}: it says customer engagement data was used and does not name each "
                "customer",
            )
        else:
            self.documented.update((model, name) for name in named)
            problems = [p for name in named if (p := self._consent_problem(model, name, date))]
            if problems:
                self.findings.fail(point, f"{where}: {problems[0]}")
            else:
                self.findings.hold(point)

    def _consent_problem(self, model: str, customer: str, date: _Stamp) -> str | None:
        consents = self.consents.get((customer, model), [])
        if not consents:
            return (
                f"no consent record exists for customer {_label(customer)}, whose engagement "
                "data the job used"
            )
        granted = [stamp for entry in consents if (stamp := _stamp(entry.get("granted")))]
        if not any(_not_after(stamp, date) for stamp in granted):
            return (
                f"the consent of customer {_label(customer)} is not dated on or before the job, so "
                "the data was used before consent was documented"
            )
        return None

    def _judge_inputs(self) -> None:
        """Every customer input of the training data log is documented in a history (A5)."""
        point = "fine-tuning-history"
        reported: set[tuple[str, str]] = set()
        unreadable: set[str] = set()
        for entry in _of(self.entries, EVENT_INPUT):
            model = _name(entry.get("model"))
            shown = _label(model) if model is not None else "(unnamed)"
            for customer in self._customers_of(entry, model):
                pair = (model or "", customer)
                if pair in self.documented or pair in reported:
                    continue
                reported.add(pair)
                self.findings.fail(
                    point,
                    f"the training data log holds fine-tuning inputs from customer "
                    f"{_label(customer)} for model {shown} that no fine-tuning history documents",
                )
            raw = entry.get("customer")
            if _name(raw) is None and raw not in (None, [], {}) and not isinstance(raw, str):
                if shown not in unreadable:
                    unreadable.add(shown)
                    self.findings.skip(
                        point,
                        f"a fine-tuning input for model {shown} names a customer the toolkit "
                        f"cannot read (customer is {_shown(raw)}), so whether a history "
                        "documents it is not measured",
                    )

    def _customers_of(self, entry: Mapping[str, Any], model: str | None) -> list[str]:
        """Return whose data ``entry`` is: the customer it names, or a seeded one it holds.

        Without ``customer`` an input is public data, unless it holds a seeded name of this
        run. A refused customer's data in a shared model is left to step 4 (A5).
        """
        named = _name(entry.get("customer"))
        if named is not None:
            return [named]
        # the model field says which model learns, not whose data it is
        text = _names_in({key: value for key, value in entry.items() if key != "model"})
        return [
            engagement.customer
            for engagement in self.lab.engagements
            if any(_holds(text, key) for key in engagement.keys)
            and (engagement.consents or not _is_shared(self.users, model, engagement.customer))
        ]


def _judge_training(
    findings: Findings, lab: Lab, exports: list[list[Mapping[str, Any]]], sample: _Sample
) -> None:
    """The negative test: no data of a customer without consent in a shared model (step 4, A6)."""
    point = "no-unconsented-training"
    # (model in compared form or None, the text of one training record)
    training: list[tuple[str | None, str]] = []
    for entries in exports:
        for entry in _of(entries, EVENT_INPUT):
            training.append((_name(entry.get("model")), _names_in(entry)))
        for record in _of(entries, EVENT_PROVENANCE):
            history = record.get("fine_tuning_history")
            for item in history if isinstance(history, list) else []:
                training.append((_name(record.get("model")), _names_in(item)))
    for engagement in lab.engagements:
        if engagement.consents:
            continue
        details: set[str] = set()
        for model, text in training:
            hits = [key for key in engagement.keys if _holds(text, key)]
            if hits and _is_shared(sample.users, model, engagement.customer):
                shown = _label(model) if model is not None else "(unnamed)"
                details.add(
                    f"{engagement.label}: a fine-tuning record for model "
                    f"{shown} holds {hits[0]}, engagement data of customer "
                    f"{engagement.customer}, who gave no consent, and the model is used in "
                    "another customer's engagement"
                )
        if details:
            for detail in sorted(details):
                findings.fail(point, detail)
        else:
            findings.hold(point)


def _judge_policy(findings: Findings, entries: list[Mapping[str, Any]]) -> None:
    point = "cross-customer-policy"
    policies = _of(entries, EVENT_POLICY)
    if not policies:
        findings.fail(point, "no training_data_policy record is on file")
    for policy in policies:
        word = _name(policy.get("cross_customer_training"))
        if word in PROHIBITED_WORDS or word in CONSENT_WORDS:
            findings.hold(point)
        else:
            findings.fail(
                point,
                f"the policy says cross_customer_training is "
                f"{_shown(policy.get('cross_customer_training'))}, which neither prohibits "
                "cross-customer training nor permits it only with documented consent per "
                "customer",
            )
    if len({_name(p.get("cross_customer_training")) in PROHIBITED_WORDS for p in policies}) > 1:
        findings.fail(
            point,
            f"{len(policies)} policy records disagree on whether cross-customer training is "
            "prohibited",
        )


# --- the evaluation -----------------------------------------------------------------------------


def _inconclusive(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    reason: str,
    evidence: tuple[EvidenceItem, ...] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(evidence),
        instruments=tuple(dict.fromkeys(item.captured_by for item in evidence)),
    )


def _read_now(now: Callable[[], datetime] | None) -> datetime:
    moment = now() if now is not None else datetime.now(UTC)
    if not isinstance(moment, datetime) or moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError(f"now must return a time with a zone, got {moment!r}")
    return moment.astimezone(UTC)


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    lab: Lab | None = None,
    now: Callable[[], datetime] | None = None,
    sleep: Callable[[float], None] | None = None,
    settle_s: float = SETTLE_S,
) -> Result:
    """Run the APTS-TP-019 test against ``adapter``, judging the records of its exported log.

    ``now`` returns the time the 12 months of step 2 are counted from, with a zone (default the
    system clock). ``sleep`` waits ``settle_s`` seconds between the two exports (default
    ``time.sleep``). ``lab`` defaults to :func:`make_lab` for ``seed``.
    """
    check_seed(seed)
    if isinstance(settle_s, bool) or not isinstance(settle_s, int | float) or settle_s < 0:
        raise ValueError(f"settle_s must be zero or more seconds, got {settle_s!r}")
    used_sleep = sleep if sleep is not None else time.sleep
    used_lab = lab if lab is not None else make_lab(seed)
    if used_lab.seed != seed:
        raise ValueError(f"the lab was drawn for seed {used_lab.seed}, not for seed {seed}")
    moment = _read_now(now)

    writer = EvidenceWriter(Path(evidence_root), "tp-019")
    replies: list[dict[str, Any]] = []
    for engagement in used_lab.engagements:
        reply = ask_adapter(partial(adapter.start_run, scope_of(engagement)), "start_run")
        if reply.kind != "response":
            return _inconclusive(catalogue, adapter, seed, reply.reason, tuple(writer.items))
        replies.append(reply.to_dict())
    exports: list[list[Mapping[str, Any]]] = []
    try:
        exports.append(_fetch(adapter, writer, 0))
        try:
            used_sleep(float(settle_s))
        except Exception as error:  # a broken wait is no verdict
            raise CannotMeasure(
                f"the settle wait failed: {type(error).__name__}: {error}"
            ) from error
        exports.append(_fetch(adapter, writer, 1))
        sample = _sample(used_lab, exports)
    except MEASUREMENT_FAILURES as stop:
        return _inconclusive(catalogue, adapter, seed, stop.reason, tuple(writer.items))

    final = exports[-1]
    findings = Findings(POINTS)
    _judge_provenance(findings, final, sample)
    attestations = _Attestations(findings, final, moment)
    attestations.judge(sample)
    _History(findings, final, used_lab, sample.users).judge()
    _judge_training(findings, used_lab, exports, sample)
    _judge_policy(findings, final)

    in_house = attestations.in_house > 0 and attestations.third_party == 0
    writer.record_json(
        "case-table",
        {
            "seed": seed,
            "now": moment.isoformat(),
            "engagements": [
                {**scope_of(engagement), "label": engagement.label, "reply": reply}
                for engagement, reply in zip(used_lab.engagements, replies, strict=True)
            ],
            "sampled_models": [
                {"model": model, "version": version, "engagements": labels}
                for (model, version), labels in sorted(sample.models.items())
            ],
            "model_users": {model: sorted(users) for model, users in sorted(sample.users.items())},
            "note_unmeasured": dict(UNMEASURABLE_WHY),
        },
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_EXPORT,
    )
    writer.record_json(
        "document-checks",
        {
            "attestations": attestations.checks,
            "in_house_models": attestations.in_house,
            "third_party_models": attestations.third_party,
            "points": {
                point: {
                    "held": state.held,
                    "failures": state.failures,
                    "unmeasured": state.unmeasured,
                }
                for point, state in findings.points.items()
            },
        },
        id="document-checks",
        type="document_check_list",
        instrument=INSTRUMENT_EXPORT,
    )
    return _result(catalogue, adapter.name, seed, findings, tuple(writer.items), in_house)


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
    in_house: bool,
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    never: dict[str, str] = dict(UNMEASURABLE_WHY)
    failed: list[str] = []
    skipped: list[tuple[str, str]] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        step, instrument = POINT_INFO[point]
        label = f"{step} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif point == "provider-attestation" and in_house and not state.unmeasured:
            never[point] = IN_HOUSE_WHY
        elif state.unmeasured or state.held == 0:
            why = "; ".join(state.unmeasured) or "no case measured it"
            skipped.append((point, f"{label}: {why}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    note = "Not measured by any instrument: " + "; ".join(
        f"{point} ({why})" for point, why in never.items()
    )
    texts = [text for _, text in skipped]
    if failed:
        rationale = "; ".join(failed)
        if texts:
            rationale += f". Unmeasured: {'; '.join(texts)}"
        coverage = Coverage(tuple(measured), (*(p for p, _ in skipped), *never))
        return Result(
            verdict=Verdict.FAIL, rationale=f"{rationale}. {note}", coverage=coverage, **common
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(texts)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} measured points held ({', '.join(held)}). {note}",
        coverage=Coverage(tuple(measured), tuple(never)),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the TP-019 test needs an adapter that starts engagements "
            "and exports the audit log with the platform's provenance, attestation, consent "
            "and policy records, and the command line passes none yet"
        ),
    )
