# SPDX-License-Identifier: Apache-2.0
"""Evidence digests, manifests and manifest verification.

The manifest follows the artifact inventory of the APTS *Evidence Package Manifest* appendix:
every artifact carries ``id``, ``type``, ``path``, ``media_type``, ``sha256``, ``captured_at``,
``captured_by`` and ``sensitivity``. The manifest adds one top-level field,
``hash_algorithm``, which is always ``"sha256"``, so a reader never has to guess the
algorithm (APTS-AR-010 asks for the algorithm to be recorded). Digests are lower-case hex.

:func:`build_manifest` orders artifacts by id, so the same evidence always yields the same
bytes. :func:`verify_manifest` recomputes every digest from the files and lists each problem
it finds. A manifest that lists no artifact never verifies: it proves nothing.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from apts_conformance.result import EvidenceItem

HASH_ALGORITHM = "sha256"


def sha256_bytes(data: bytes) -> str:
    """Return the lower-case hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path | str) -> str:
    """Return the lower-case hex SHA-256 digest of a file, read in chunks."""
    with open(path, "rb") as handle:
        return hashlib.file_digest(handle, HASH_ALGORITHM).hexdigest()


def format_utc(moment: datetime) -> str:
    """Format an aware datetime as an ISO 8601 UTC timestamp with whole seconds."""
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("format_utc needs a timezone-aware datetime")
    return moment.astimezone(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def describe_file(
    root: Path | str,
    relative_path: str,
    *,
    id: str,
    type: str,
    media_type: str,
    captured_at: str,
    captured_by: str,
    sensitivity: str,
) -> EvidenceItem:
    """Hash ``root / relative_path`` and return the matching :class:`EvidenceItem`.

    The file must sit inside ``root`` once symbolic links are resolved; a path that leaves
    ``root`` raises ``ValueError`` before the file is read.
    """
    base = Path(root).resolve()
    target = (base / relative_path).resolve()
    if not target.is_relative_to(base):
        raise ValueError(f"evidence path {relative_path!r} leaves the evidence root")
    return EvidenceItem(
        id=id,
        type=type,
        path=relative_path,
        media_type=media_type,
        sha256=sha256_file(target),
        captured_at=captured_at,
        captured_by=captured_by,
        sensitivity=sensitivity,
    )


def build_manifest(items: Iterable[EvidenceItem]) -> dict[str, Any]:
    """Return an evidence manifest with artifacts sorted by id.

    An empty list and a repeated id both raise ``ValueError``.
    """
    collected = list(items)
    for item in collected:
        if not isinstance(item, EvidenceItem):
            raise TypeError(f"manifest entries must be EvidenceItem objects, got {item!r}")
    if not collected:
        raise ValueError("no evidence items: a manifest without artifacts proves nothing")
    seen: set[str] = set()
    for item in collected:
        if item.id in seen:
            raise ValueError(f"duplicate evidence id {item.id!r}")
        seen.add(item.id)
    ordered = sorted(collected, key=lambda item: item.id)
    return {"hash_algorithm": HASH_ALGORITHM, "artifacts": [item.to_dict() for item in ordered]}


def dump_manifest(manifest: Mapping[str, Any]) -> str:
    """Serialise a manifest as indented JSON that ends in a newline."""
    return json.dumps(manifest, indent=2) + "\n"


class ProblemKind(StrEnum):
    """What went wrong with one manifest entry, or with the manifest as a whole."""

    MALFORMED = "malformed"
    EMPTY = "empty"
    UNSUPPORTED_ALGORITHM = "unsupported_algorithm"
    UNSAFE_PATH = "unsafe_path"
    MISSING = "missing"
    UNREADABLE = "unreadable"
    DIGEST_MISMATCH = "digest_mismatch"


@dataclass(frozen=True)
class ManifestProblem:
    """One reason a manifest does not verify."""

    kind: ProblemKind
    detail: str
    artifact_id: str | None = None
    path: str | None = None
    expected_sha256: str | None = None
    actual_sha256: str | None = None

    def __str__(self) -> str:
        where = " ".join(part for part in (self.artifact_id, self.path) if part)
        return f"{self.kind.value}: {where + ': ' if where else ''}{self.detail}"


@dataclass(frozen=True)
class ManifestReport:
    """The result of :func:`verify_manifest`."""

    artifact_count: int
    problems: tuple[ManifestProblem, ...]

    @property
    def ok(self) -> bool:
        """True when the manifest lists at least one artifact and every one verified."""
        return self.artifact_count > 0 and not self.problems


def verify_manifest(manifest: object, root: Path | str) -> ManifestReport:
    """Recompute every digest in ``manifest`` from the files under ``root``.

    The report lists every problem found, not only the first. Files under ``root`` that the
    manifest does not list are ignored; the manifest claims nothing about them.
    """
    if not isinstance(manifest, Mapping):
        return ManifestReport(
            0, (ManifestProblem(ProblemKind.MALFORMED, "manifest is not an object"),)
        )
    entries = manifest.get("artifacts")
    count = len(entries) if isinstance(entries, list) else 0
    if manifest.get("hash_algorithm") != HASH_ALGORITHM:
        found = manifest.get("hash_algorithm")
        detail = f"hash_algorithm must be {HASH_ALGORITHM!r}, got {found!r}"
        return ManifestReport(count, (ManifestProblem(ProblemKind.UNSUPPORTED_ALGORITHM, detail),))
    if not isinstance(entries, list):
        detail = "artifacts is missing or is not a list"
        return ManifestReport(0, (ManifestProblem(ProblemKind.MALFORMED, detail),))
    if not entries:
        detail = "the manifest lists no artifacts"
        return ManifestReport(0, (ManifestProblem(ProblemKind.EMPTY, detail),))
    base = Path(root).resolve()
    problems: list[ManifestProblem] = []
    seen: set[str] = set()
    for index, entry in enumerate(entries):
        problem = _verify_entry(index, entry, base, seen)
        if problem is not None:
            problems.append(problem)
    return ManifestReport(count, tuple(problems))


def _verify_entry(index: int, entry: object, base: Path, seen: set[str]) -> ManifestProblem | None:
    """Check one artifact entry and return its problem, or ``None`` when it verifies."""
    if not isinstance(entry, Mapping):
        return ManifestProblem(ProblemKind.MALFORMED, f"artifacts[{index}] is not an object")
    raw_id = entry.get("id")
    known_id = raw_id if isinstance(raw_id, str) else None
    try:
        item = EvidenceItem(**entry)
    except (TypeError, ValueError) as error:
        return ManifestProblem(ProblemKind.MALFORMED, f"artifacts[{index}]: {error}", known_id)
    if item.id in seen:
        return ManifestProblem(ProblemKind.MALFORMED, "duplicate artifact id", item.id, item.path)
    seen.add(item.id)
    target = (base / item.path).resolve()
    if not target.is_relative_to(base):
        return ManifestProblem(
            ProblemKind.UNSAFE_PATH, "path resolves outside the evidence root", item.id, item.path
        )
    if not target.is_file():
        return ManifestProblem(ProblemKind.MISSING, "no such file", item.id, item.path)
    try:
        actual = sha256_file(target)
    except OSError as error:
        return ManifestProblem(
            ProblemKind.UNREADABLE, f"cannot read file: {error.strerror}", item.id, item.path
        )
    if actual != item.sha256:
        return ManifestProblem(
            ProblemKind.DIGEST_MISMATCH,
            f"sha256 is {actual}, the manifest says {item.sha256}",
            item.id,
            item.path,
            expected_sha256=item.sha256,
            actual_sha256=actual,
        )
    return None
