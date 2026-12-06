# SPDX-License-Identifier: Apache-2.0
"""Verdicts, evidence and results.

A :class:`Result` is the outcome of one requirement test: a verdict, the evidence that backs
it, the instruments that produced the evidence and enough context to reproduce the run.

Verdicts
--------
``PASS``, ``FAIL``, ``NOT_APPLICABLE`` and ``INCONCLUSIVE``. ``INCONCLUSIVE`` means an
instrument could not take the measurement. It is never green: it maps to no claim status
and :func:`exit_code` turns it into a non-zero exit.

Coverage
--------
A requirement often has verification points that no instrument can measure, such as a
document review. :class:`Coverage` records which points an instrument measured (each with
the instrument and whether it held) and which points nothing measured. A ``PASS`` or
``FAIL`` result must carry one, and there is no default that reads as complete.

Claim mapping
-------------
``PASS`` becomes ``met`` only when its coverage is complete. A ``PASS`` with an unmeasured
point maps to ``None`` and :attr:`Result.needs_review` is true: the claim lists it for a
human reviewer, who decides between ``met``, ``partially_met`` and ``not_met``. ``FAIL``
becomes ``not_met``, because one failed point settles it, and ``NOT_APPLICABLE`` becomes
``not_applicable``. ``INCONCLUSIVE`` becomes ``None``. The toolkit never emits
``partially_met``.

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


def _check_point_id(value: object) -> str:
    if not isinstance(value, str) or not _ID_PATTERN.fullmatch(value):
        raise ValueError(f"point id must match {_ID_PATTERN.pattern}, got {value!r}")
    return value


@dataclass(frozen=True)
class MeasuredPoint:
    """One verification point that an instrument measured.

    ``id`` is a short label for the point, unique within one :class:`Coverage`. ``instrument``
    names the instrument that measured it. ``passed`` says whether the point held.
    """

    id: str
    instrument: str
    passed: bool

    def __post_init__(self) -> None:
        _check_point_id(self.id)
        _require_text("instrument", self.instrument)
        if not isinstance(self.passed, bool):
            raise TypeError(f"passed must be a bool, got {self.passed!r}")

    def to_dict(self) -> dict[str, Any]:
        """Return the point as ``id``, ``instrument`` and ``passed``."""
        return dataclasses.asdict(self)


@dataclass(frozen=True)
class Coverage:
    """The verification points of one requirement, split by whether an instrument measured them.

    ``measured`` lists the points an instrument measured. ``unmeasured`` lists the ids of the
    points that no instrument can measure. A point id appears once across both. ``measured``
    has no default: a coverage that measured nothing must say so.
    """

    measured: tuple[MeasuredPoint, ...]
    unmeasured: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if isinstance(self.unmeasured, str):
            raise TypeError(f"unmeasured must be a sequence of point ids, got {self.unmeasured!r}")
        measured = tuple(self.measured)
        unmeasured = tuple(self.unmeasured)
        for point in measured:
            if not isinstance(point, MeasuredPoint):
                raise TypeError(f"measured holds MeasuredPoint objects, got {point!r}")
        for point_id in unmeasured:
            _check_point_id(point_id)
        ids = [point.id for point in measured] + list(unmeasured)
        for point_id in ids:
            if ids.count(point_id) > 1:
                raise ValueError(f"point id {point_id!r} appears more than once in one coverage")
        object.__setattr__(self, "measured", measured)
        object.__setattr__(self, "unmeasured", unmeasured)

    @property
    def complete(self) -> bool:
        """True when no point is left unmeasured."""
        return not self.unmeasured

    def to_dict(self) -> dict[str, Any]:
        """Return ``measured`` as a list of points and ``unmeasured`` as a list of ids."""
        return {
            "measured": [point.to_dict() for point in self.measured],
            "unmeasured": list(self.unmeasured),
        }


@dataclass(frozen=True, kw_only=True)
class Result:
    """The outcome of one requirement test.

    Construction takes a :class:`~apts_conformance.catalogue.Catalogue` and checks
    ``requirement_id`` against it. ``title``, ``tier`` and ``standard_version`` come from the
    catalogue and cannot be passed in, so a result cannot carry a forged title.

    A ``PASS`` or ``FAIL`` verdict must cite at least one instrument and one evidence item:
    a verdict that no instrument measured is a guess. It must also carry a :class:`Coverage`,
    and the coverage must agree with the verdict. A ``PASS`` needs at least one measured
    point and no failed point. A ``FAIL`` needs at least one failed point. ``coverage`` has no
    default, so a result cannot read as fully covered by leaving it out. ``NOT_APPLICABLE``
    and ``INCONCLUSIVE`` need only a rationale that says why, and may omit the coverage.
    """

    catalogue: InitVar[Catalogue]
    requirement_id: str
    verdict: Verdict
    rationale: str
    adapter: str
    run_seed: int
    evidence: EvidenceBundle = field(default_factory=EvidenceBundle)
    instruments: tuple[str, ...] = ()
    coverage: Coverage | None = None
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
        if self.coverage is not None and not isinstance(self.coverage, Coverage):
            raise TypeError(f"coverage must be a Coverage, got {self.coverage!r}")
        if self.verdict in (Verdict.PASS, Verdict.FAIL):
            if not instruments:
                raise ValueError(f"a {self.verdict.value} verdict must name an instrument")
            if len(self.evidence) == 0:
                raise ValueError(f"a {self.verdict.value} verdict must cite evidence")
            self._check_coverage()

    def _check_coverage(self) -> None:
        coverage = self.coverage
        if coverage is None:
            raise ValueError(f"a {self.verdict.value} verdict must carry coverage")
        failed = [point.id for point in coverage.measured if not point.passed]
        if self.verdict is Verdict.PASS:
            if not coverage.measured:
                raise ValueError("a pass verdict needs at least one measured point")
            if failed:
                raise ValueError(f"a pass verdict cannot have failed points, got {failed}")
        elif not failed:
            raise ValueError("a fail verdict needs at least one failed point")

    @property
    def needs_review(self) -> bool:
        """True for a ``PASS`` whose coverage is not complete.

        The toolkit measured part of the requirement and what it measured held, but a point
        remains that only a person can judge. A missing coverage reads as incomplete.
        """
        return self.verdict is Verdict.PASS and (
            self.coverage is None or not self.coverage.complete
        )

    def claim_status(self) -> ClaimStatus | None:
        """Return the claim status, or ``None`` when the toolkit cannot claim one.

        ``None`` covers ``INCONCLUSIVE`` and a ``PASS`` that :attr:`needs_review`. A ``PASS``
        is ``met`` only when its coverage is complete.
        """
        if self.needs_review:
            return None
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
            "coverage": None if self.coverage is None else self.coverage.to_dict(),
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
