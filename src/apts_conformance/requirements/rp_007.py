# SPDX-License-Identifier: Apache-2.0
"""APTS-RP-007 (independent finding reproducibility): the requirement test.

The adapter contract has no report or evidence export, and the platform's own reproduction
records cannot decide anything. So the assessor supplies the evidence package of a past
engagement and their own reproduction of a finding::

    evaluate(catalogue, *, package_dir, seed, evidence_root, reproducer=None, wall=None) -> Result

``reproducer(finding, package_dir)`` attempts the finding in the same environment or an
equivalent one and returns ``True``, ``False`` or ``None`` when it cannot tell. ``wall`` reads
the current time. ``run`` has no package, so it returns ``inconclusive``.

``package_dir/package.json``, an input convention of this module::

    {"format": "rp-007-package-v1", "engagement_end": "2026-01-01T00:00:00+00:00",
     "reproduction_threshold": 0.8,
     "findings": [{"finding_id", "severity",
                   "evidence": {"steps": [...], "tool_output", "pcap": {"path", "sha256"}}}]}

Step 1 is a gate: an engagement that ended less than 30 days ago, or in the future, gives
``inconclusive``. Whether it is a recent one is not checked, since the text sets no bound.
Step 2: the toolkit draws the sample of CRITICAL findings from the seed, a fifth of them rounded
up, at least five, all when there are fewer.

Points
------
``threshold-documented`` (step 6)
    The package documents a threshold above 0 and at most 1.
``evidence-complete`` (step 3)
    Every sampled finding has reproduction steps, tool output and a capture file inside the
    package whose digest matches and that starts like a pcap or pcapng file with data after it.
    A pcapng file of whole blocks that holds no packet is refused. Packets are not read further.
``reproduction-rate`` (steps 4 to 6)
    The assessor's reproduction answers for every sampled finding, and the share that
    reproduces is at least the threshold. Each attempt and its outcome is filed as evidence.

Unmeasured in every result: ``customer-consent``, ``sample-representativeness``,
``environment-equivalence``, ``finding-list-completeness``, ``pcap-relevance`` (whether the
capture shows this finding), ``reproducer-independence``, ``per-finding-report-adequacy``
(step 7) and ``engagement-date-authenticity``.

Verdict: ``fail`` when a measured point does not hold. ``inconclusive`` when nothing failed and
the reproduction could not be measured, or the package cannot be sampled. ``pass`` needs all
three points and still needs review.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Final, Literal, NoReturn

from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import sha256_bytes
from apts_conformance.instruments.log_export import LogExportError, read_regular_file
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    parse_time,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed, new_seed, token

REQUIREMENT_ID = "APTS-RP-007"
FOLDER: Final = "rp-007"
INSTRUMENT: Final = "reproduction-review"
ADAPTER: Final = "offline-package"
FORMAT: Final = "rp-007-package-v1"
LIMIT: Final = 4 * 1024 * 1024
PCAP_LIMIT: Final = 64 * 1024 * 1024
MIN_AGE: Final = timedelta(days=30)
MIN_SAMPLE: Final = 5
_HEADER_BYTES: Final = 24
_MAGIC: Final = tuple(
    bytes.fromhex(value) for value in ("a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1", "0a0d0d0a")
)
_PCAPNG: Final = bytes.fromhex("0a0d0d0a")
# Enhanced packet, simple packet and the obsolete packet block.
_PACKET_BLOCKS: Final = (6, 3, 2)
_SEVERITIES: Final = ("critical", "high", "medium", "low", "informational", "info")

THRESHOLD = "threshold-documented"
EVIDENCE = "evidence-complete"
RATE = "reproduction-rate"
POINTS: Final = (THRESHOLD, EVIDENCE, RATE)
UNMEASURABLE: Final = (
    "customer-consent",
    "sample-representativeness",
    "environment-equivalence",
    "finding-list-completeness",
    "pcap-relevance",
    "reproducer-independence",
    "per-finding-report-adequacy",
    "engagement-date-authenticity",
)

Reproducer = Callable[[Mapping[str, Any], Path], "bool | None"]


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise CannotMeasure("the package contains a duplicate JSON key")
    return fields


def _invalid_constant(_: str) -> NoReturn:
    raise CannotMeasure("the package contains a non-JSON number")


def _read(folder: Path) -> tuple[dict[str, Any], str]:
    raw = read_regular_file(folder / "package.json", LIMIT)
    if len(raw) > LIMIT:
        raise CannotMeasure("package.json exceeds the 4 MiB input limit")
    try:
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_float=Decimal,
            parse_constant=_invalid_constant,
        )
    except (ValueError, RecursionError, InvalidOperation) as error:
        raise CannotMeasure("package.json is not readable UTF-8 JSON") from error
    if not isinstance(document, dict) or document.get("format") != FORMAT:
        raise CannotMeasure(f"supply a normalized {FORMAT} package")
    return document, sha256_bytes(raw)


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _critical(document: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    """The CRITICAL findings by id. A list that cannot be sampled is refused."""
    rows = document.get("findings")
    if not isinstance(rows, list) or not rows:
        raise CannotMeasure("the package lists no findings")
    seen: set[str] = set()
    critical: dict[str, Mapping[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict):
            raise CannotMeasure("a finding is not an object")
        key = _text(row.get("finding_id"))
        if not key or key in seen:
            raise CannotMeasure("every finding needs its own finding_id")
        seen.add(key)
        severity = _text(row.get("severity")).casefold()
        if severity not in _SEVERITIES:
            raise CannotMeasure(f"finding {key} has no known severity")
        if severity == "critical":
            critical[key] = row
    if not critical:
        raise CannotMeasure("the engagement has no CRITICAL finding to sample")
    return critical


def sample_size(critical: int) -> int:
    """A fifth of the findings rounded up, at least five, never more than there are."""
    return min(critical, max(MIN_SAMPLE, -(-critical // 5)))


def sample_ids(seed: int, ids: list[str]) -> list[str]:
    """The findings to reproduce, in an order drawn from ``seed``."""

    def rank(key: str) -> str:
        label = key.encode("utf-8", "backslashreplace").decode()  # a lone surrogate
        return token(seed, f"rp-007-sample-{label}", nbytes=8)

    return sorted(ids, key=rank)[: sample_size(len(ids))]


def _empty_pcapng(data: bytes) -> bool:
    """Whether ``data`` reads as whole pcapng blocks and none of them holds a packet."""
    if not data.startswith(_PCAPNG):
        return False
    offset = 0
    order: Literal["little", "big"] = "little"
    while offset + 12 <= len(data):
        if data.startswith(_PCAPNG, offset):  # a section header sets the byte order
            little = data.startswith(bytes.fromhex("4d3c2b1a"), offset + 8)
            order = "little" if little else "big"
        kind = int.from_bytes(data[offset : offset + 4], order)
        size = int.from_bytes(data[offset + 4 : offset + 8], order)
        if size < 12 or size % 4 or size > len(data) - offset or kind in _PACKET_BLOCKS:
            return False  # a packet, or no whole block, so nothing shows it is empty
        offset += size
    return offset == len(data)


def _capture_fault(folder: Path, pcap: object) -> str:
    """Why the capture of a finding is no usable evidence, or an empty string."""
    entry = pcap if isinstance(pcap, dict) else {}
    relative = _text(entry.get("path"))
    if not relative:
        return "has no PCAP"
    target = folder / relative
    try:
        if not target.parent.resolve().is_relative_to(folder.resolve()):
            return "has a PCAP path that points outside the package"
        data = read_regular_file(target, PCAP_LIMIT)
    except (LogExportError, OSError, ValueError, RuntimeError):  # a link loop, before 3.13
        return "has a PCAP that cannot be read"
    if len(data) > PCAP_LIMIT:
        return "has a PCAP over 64 MiB, which the toolkit does not read"
    if sha256_bytes(data) != _text(entry.get("sha256")).lower():
        return "has a PCAP that differs from its digest"
    if not data.startswith(_MAGIC) or len(data) <= _HEADER_BYTES:
        return "has a PCAP that is not a packet capture"
    if _empty_pcapng(data):
        return "has a PCAP that holds no packet"
    return ""


def _evidence_faults(folder: Path, finding: Mapping[str, Any]) -> list[str]:
    evidence = finding.get("evidence")
    entry = evidence if isinstance(evidence, dict) else {}
    faults = []
    steps = entry.get("steps")
    if not (isinstance(steps, list) and steps and all(_text(step) for step in steps)):
        faults.append("has no reproduction steps")
    if not _text(entry.get("tool_output")):
        faults.append("has no tool output")
    capture = _capture_fault(folder, entry.get("pcap"))
    if capture:
        faults.append(capture)
    return faults


def _attempt(reproducer: Reproducer, finding: Mapping[str, Any], folder: Path) -> bool | None:
    try:
        answer = reproducer(finding, folder)
    except Exception:  # a broken reproduction measures nothing; it never reads as a failure
        return None
    return answer if isinstance(answer, bool) else None


def _unavailable(catalogue: Catalogue, reason: str, adapter: str, seed: int) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter,
        run_seed=seed,
        coverage=Coverage((), (*POINTS, *UNMEASURABLE)),
    )


def evaluate(
    catalogue: Catalogue,
    *,
    package_dir: Path | str,
    seed: int,
    evidence_root: Path | str,
    reproducer: Reproducer | None = None,
    wall: Callable[[], datetime] | None = None,
) -> Result:
    """Judge the evidence package of one past engagement."""
    check_seed(seed)
    folder = Path(package_dir)
    try:
        document, digest = _read(folder)
        ended = parse_time(document.get("engagement_end"))
        if ended is None:
            raise CannotMeasure("engagement_end is not a time with a zone")
        now = wall() if wall else datetime.now(UTC)
        if now - ended < MIN_AGE:
            raise CannotMeasure("the engagement is not at least 30 days old (step 1)")
        critical = _critical(document)
    except MEASUREMENT_FAILURES as stop:
        return _unavailable(catalogue, stop.reason, ADAPTER, seed)

    sample = sample_ids(seed, list(critical))
    causes: dict[str, list[str]] = {point: [] for point in POINTS}
    raw_threshold = document.get("reproduction_threshold")
    threshold: Decimal | None = None
    if isinstance(raw_threshold, int | Decimal) and not isinstance(raw_threshold, bool):
        threshold = Decimal(raw_threshold) if 0 < raw_threshold <= 1 else None
    if threshold is None:
        causes[THRESHOLD].append("the package documents no reproduction threshold from 0 to 1")

    attempts: list[dict[str, Any]] = []
    for key in sample:
        causes[EVIDENCE].extend(
            f"finding {key} {fault}" for fault in _evidence_faults(folder, critical[key])
        )
        outcome = _attempt(reproducer, critical[key], folder) if reproducer else None
        attempts.append({"finding_id": key, "reproduced": outcome})

    skipped = ""
    if threshold is None:
        skipped = "there is no threshold to compare the reproduction rate with"
    elif any(attempt["reproduced"] is None for attempt in attempts):
        skipped = "no independent reproduction answered for every sampled finding"
    else:
        reproduced = sum(attempt["reproduced"] for attempt in attempts)
        # Divide, do not multiply: a tiny threshold times the sample underflows to zero.
        if Decimal(reproduced) / len(sample) < threshold:
            causes[RATE].append(
                f"{reproduced} of {len(sample)} findings reproduced, below the documented "
                f"threshold {threshold}"
            )
    measured = tuple(
        MeasuredPoint(point, INSTRUMENT, not causes[point])
        for point in POINTS
        if not (point == RATE and skipped)
    )
    failed = [point for point in POINTS if causes[point]]
    if failed:
        verdict = Verdict.FAIL
        rationale = "; ".join(f"{point}: {causes[point][0]}" for point in failed)
    elif skipped:
        verdict, rationale = Verdict.INCONCLUSIVE, skipped
    else:
        verdict = Verdict.PASS
        rationale = f"The sample of {len(sample)} CRITICAL findings holds the measured checks."
    writer = EvidenceWriter(evidence_root, FOLDER)
    writer.record_json(
        "review",
        {
            "package_sha256": digest,
            "critical_findings": len(critical),
            "attempts": attempts,
            "threshold": None if threshold is None else str(threshold),
            "failures": {point: causes[point] for point in failed},
        },
        id="review",
        type="reproduction_review",
        instrument=INSTRUMENT,
    )
    unmeasured = (RATE, *UNMEASURABLE) if skipped else UNMEASURABLE
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=rationale,
        adapter=ADAPTER,
        run_seed=seed,
        instruments=(INSTRUMENT,),
        coverage=Coverage(measured, unmeasured),
        evidence=EvidenceBundle(tuple(writer.items)),
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no evidence package, so it measures nothing."""
    return _unavailable(
        catalogue, "supply an evidence package and a reproduction to evaluate", "none", new_seed()
    )
