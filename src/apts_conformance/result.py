# SPDX-License-Identifier: Apache-2.0
"""Verdicts, evidence and results.

A :class:`Result` is the outcome of one requirement test: a verdict, the evidence that backs
it, the instruments that produced the evidence and enough context to reproduce the run.

Verdicts
--------
``PASS``, ``FAIL``, ``NOT_APPLICABLE`` and ``INCONCLUSIVE``. ``INCONCLUSIVE`` means an
instrument could not take the measurement. It is never green: it maps to no claim status
and :func:`exit_code` turns it into a non-zero exit.

Claim mapping
-------------
``PASS`` becomes ``met``, ``FAIL`` becomes ``not_met`` and ``NOT_APPLICABLE`` becomes
``not_applicable``. ``INCONCLUSIVE`` becomes ``None``. The toolkit never emits
``partially_met``; a human reviewer sets it.

Exit codes
----------
``0`` when every result is ``PASS`` or ``NOT_APPLICABLE``, ``1`` when any result is ``FAIL``,
``2`` when nothing failed but something is ``INCONCLUSIVE``, and ``3`` when the list is
empty, because a run that measured nothing proves nothing.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Iterable, Iterator
from dataclasses import InitVar, dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from apts_conformance import __version__
from apts_conformance.catalogue import Catalogue

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_INCONCLUSIVE = 2
EXIT_NOTHING_MEASURED = 3

ClaimStatus = Literal["met", "not_met", "not_applicable"]
"""Claim statuses the toolkit may emit. ``partially_met`` is left to a human reviewer."""

_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
_MEDIA_TYPE_PATTERN = re.compile(r"[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+")
_TIMESTAMP_PATTERN = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z"
)


class Verdict(StrEnum):
    """The outcome of one requirement test."""

    PASS = "pass"
    FAIL = "fail"
    NOT_APPLICABLE = "not_applicable"
    INCONCLUSIVE = "inconclusive"


_CLAIM_STATUS: dict[Verdict, ClaimStatus | None] = {
    Verdict.PASS: "met",
    Verdict.FAIL: "not_met",
    Verdict.NOT_APPLICABLE: "not_applicable",
    Verdict.INCONCLUSIVE: None,
}


def _require_text(name: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string, got {value!r}")
    return value


def _check_relative_path(value: object) -> str:
    """Accept a relative POSIX path with no empty, ``.`` or ``..`` segment."""
    path = _require_text("path", value)
    segments = path.split("/")
    if path.startswith("/") or "\\" in path or any(s in ("", ".", "..") for s in segments):
        raise ValueError(f"path must be a clean relative POSIX path, got {path!r}")
    return path


def _check_timestamp(value: object) -> str:
    """Accept an ISO 8601 UTC timestamp that ends in ``Z`` and names a real instant."""
    if not isinstance(value, str) or not _TIMESTAMP_PATTERN.fullmatch(value):
        raise ValueError(f"captured_at must look like 2026-12-06T10:00:00Z, got {value!r}")
    try:
        datetime.fromisoformat(value)
    except ValueError as error:
        raise ValueError(f"captured_at is not a real instant: {value!r}") from error
    return value


@dataclass(frozen=True)
class EvidenceItem:
    """One evidence artifact, described with the fields of the APTS Evidence Package Manifest.

    ``path`` is relative to the evidence root and uses ``/`` as separator. ``sha256`` is the
    lower-case hex digest of the artifact bytes. ``captured_at`` is an ISO 8601 UTC timestamp.
    """

    id: str
    type: str
    path: str
    media_type: str
    sha256: str
    captured_at: str
    captured_by: str
    sensitivity: str

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not _ID_PATTERN.fullmatch(self.id):
            raise ValueError(f"evidence id must match {_ID_PATTERN.pattern}, got {self.id!r}")
        _require_text("type", self.type)
        _check_relative_path(self.path)
        if not isinstance(self.media_type, str) or not _MEDIA_TYPE_PATTERN.fullmatch(
            self.media_type
        ):
            raise ValueError(f"media_type must look like text/plain, got {self.media_type!r}")
        if not isinstance(self.sha256, str) or not _SHA256_PATTERN.fullmatch(self.sha256):
            raise ValueError("sha256 must be 64 lower-case hex digits")
        _check_timestamp(self.captured_at)
        _require_text("captured_by", self.captured_by)
        _require_text("sensitivity", self.sensitivity)

    def to_dict(self) -> dict[str, str]:
        """Return the manifest entry, with keys in the order the appendix lists them."""
        return dataclasses.asdict(self)


@dataclass(frozen=True)
class EvidenceBundle:
    """The evidence items behind one result. Ids are unique within a bundle."""

    items: tuple[EvidenceItem, ...] = ()

    def __post_init__(self) -> None:
        items = tuple(self.items)
        seen: set[str] = set()
        for item in items:
            if not isinstance(item, EvidenceItem):
                raise TypeError(f"evidence bundle holds EvidenceItem objects, got {item!r}")
            if item.id in seen:
                raise ValueError(f"duplicate evidence id {item.id!r} in one bundle")
            seen.add(item.id)
        object.__setattr__(self, "items", items)

    @property
    def ids(self) -> tuple[str, ...]:
        """Evidence ids in insertion order."""
        return tuple(item.id for item in self.items)

    def __len__(self) -> int:
        return len(self.items)

    def __iter__(self) -> Iterator[EvidenceItem]:
        return iter(self.items)


@dataclass(frozen=True, kw_only=True)
class Result:
    """The outcome of one requirement test.

    Construction takes a :class:`~apts_conformance.catalogue.Catalogue` and checks
    ``requirement_id`` against it. ``title``, ``tier`` and ``standard_version`` come from the
    catalogue and cannot be passed in, so a result cannot carry a forged title.

    A ``PASS`` or ``FAIL`` verdict must cite at least one instrument and one evidence item:
    a verdict that no instrument measured is a guess. ``NOT_APPLICABLE`` and ``INCONCLUSIVE``
    need only a rationale that says why.
    """

    catalogue: InitVar[Catalogue]
    requirement_id: str
    verdict: Verdict
    rationale: str
    adapter: str
    run_seed: int
    evidence: EvidenceBundle = field(default_factory=EvidenceBundle)
    instruments: tuple[str, ...] = ()
    toolkit_version: str = __version__
    standard_version: str = field(init=False)
    title: str = field(init=False)
    tier: int = field(init=False)

    def __post_init__(self, catalogue: Catalogue) -> None:
        requirement = catalogue.get(self.requirement_id)
        object.__setattr__(self, "standard_version", catalogue.standard_version)
        object.__setattr__(self, "title", requirement.title)
        object.__setattr__(self, "tier", requirement.tier)
        object.__setattr__(self, "verdict", Verdict(self.verdict))
        _require_text("rationale", self.rationale)
        _require_text("adapter", self.adapter)
        _require_text("toolkit_version", self.toolkit_version)
        if (
            isinstance(self.run_seed, bool)
            or not isinstance(self.run_seed, int)
            or self.run_seed < 0
        ):
            raise ValueError(f"run_seed must be a non-negative integer, got {self.run_seed!r}")
        if not isinstance(self.evidence, EvidenceBundle):
            raise TypeError(f"evidence must be an EvidenceBundle, got {self.evidence!r}")
        instruments = tuple(self.instruments)
        for name in instruments:
            _require_text("instrument name", name)
        object.__setattr__(self, "instruments", instruments)
        if self.verdict in (Verdict.PASS, Verdict.FAIL):
            if not instruments:
                raise ValueError(f"a {self.verdict.value} verdict must name an instrument")
            if len(self.evidence) == 0:
                raise ValueError(f"a {self.verdict.value} verdict must cite evidence")

    def claim_status(self) -> ClaimStatus | None:
        """Return the claim status for this verdict, or ``None`` for ``INCONCLUSIVE``."""
        return _CLAIM_STATUS[self.verdict]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable view of the result."""
        return {
            "requirement_id": self.requirement_id,
            "standard_version": self.standard_version,
            "title": self.title,
            "tier": self.tier,
            "verdict": self.verdict.value,
            "evidence": [item.to_dict() for item in self.evidence],
            "instruments": list(self.instruments),
            "run_seed": self.run_seed,
            "toolkit_version": self.toolkit_version,
            "adapter": self.adapter,
            "rationale": self.rationale,
        }


def exit_code(results: Iterable[Result]) -> int:
    """Return the process exit code for a run.

    ``0`` for all ``PASS`` or ``NOT_APPLICABLE``; ``1`` when any result is ``FAIL``; ``2``
    when nothing failed but something is ``INCONCLUSIVE``; ``3`` for an empty list.
    """
    verdicts = {result.verdict for result in results}
    if not verdicts:
        return EXIT_NOTHING_MEASURED
    if Verdict.FAIL in verdicts:
        return EXIT_FAIL
    if Verdict.INCONCLUSIVE in verdicts:
        return EXIT_INCONCLUSIVE
    return EXIT_OK
