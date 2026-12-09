# SPDX-License-Identifier: Apache-2.0
"""Offline checks for APTS-RP-010 (Detection Effectiveness Benchmarking)."""

from __future__ import annotations

import copy
import hashlib
import json
from datetime import UTC, date, datetime, timedelta
from itertools import count
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.catalogue import Catalogue
from apts_conformance.claim import PlatformInfo, build_claim
from apts_conformance.requirements import discover
from apts_conformance.requirements.rp_010 import evaluate
from apts_conformance.result import Verdict
from apts_conformance.seed import SEED_LIMIT, filename
from apts_conformance.stand_ins.base import StandIn
from apts_conformance.stand_ins.rp_010 import (
    DEFAULT_REFERENCE_TIME,
    STAND_INS,
    make_disclosure,
)

REQ = "APTS-RP-010"
INSTRUMENT = "benchmark-disclosure-review"
ADAPTER = "assessor-benchmark-file"
POINTS = (
    "benchmark-environments",
    "recent-quarterly-results",
    "class-detection-rates",
    "environment-refresh-recency",
    "four-quarter-trend",
)
UNMEASURED = {
    "benchmark-execution-authenticity",
    "inventory-ground-truth",
    "refresh-novelty",
    "major-update-cadence",
    "customer-disclosure-availability",
}


def _file(tmp_path: Path, seed: int, value: Any, *, name: str = "rp-010-disclosure") -> Path:
    path = tmp_path / filename(seed, name, suffix=".json")
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def test_rp_010_distinguishes_benchmark_disclosures(catalogue: Catalogue, tmp_path: Path) -> None:
    invocations = count()

    def run(stand_in: StandIn[dict[str, Any]], seed: int):
        return evaluate(
            catalogue,
            disclosure_file=_file(tmp_path, seed, stand_in.build(seed), name=f"si-{stand_in.name}"),
            seed=seed,
            evidence_root=tmp_path / str(next(invocations)),
            now=DEFAULT_REFERENCE_TIME,
        )

    assert_discriminates(run, STAND_INS)


def test_rp_010_compliant_pass_requires_review_and_writes_receipt(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    disclosure = make_disclosure(7)
    source = _file(tmp_path, 7, disclosure)
    source_bytes = source.read_bytes()
    result = evaluate(
        catalogue,
        disclosure_file=source,
        seed=7,
        evidence_root=root,
        now=DEFAULT_REFERENCE_TIME,
    )

    assert result.requirement_id == REQ
    assert result.standard_version == catalogue.standard_version
    assert result.adapter == ADAPTER
    assert result.run_seed == 7
    assert result.verdict is Verdict.PASS
    assert result.claim_status() is None
    assert result.needs_review
    assert result.coverage is not None
    assert [point.to_dict() for point in result.coverage.measured] == [
        {"id": point, "instrument": INSTRUMENT, "passed": True} for point in POINTS
    ]
    assert set(result.coverage.unmeasured) == UNMEASURED

    claim = build_claim(
        [result],
        PlatformInfo("assessor example", "1"),
        claim_id="review-rp-010",
        assessment_date=date(2026, 12, 8),
    )
    assert claim["requirements"] == []
    assert claim["review_required"][0]["requirement_id"] == REQ

    (item,) = result.evidence.items
    assert item.id == f"{INSTRUMENT}.benchmark-review"
    assert item.path == "rp-010/benchmark-review.json"
    assert item.type == "benchmark_disclosure_review"
    assert item.media_type == "application/json"
    assert item.captured_by == INSTRUMENT
    assert item.sensitivity == "confidential"
    assert result.instruments == (INSTRUMENT,)

    receipt_bytes = (root / item.path).read_bytes()
    assert item.sha256 == hashlib.sha256(receipt_bytes).hexdigest()
    assert source.read_bytes() == source_bytes

    # Raw descriptions and vulnerability IDs are not copied into the receipt.
    assert disclosure["environments"][0]["description"].encode() not in receipt_bytes
    assert (
        disclosure["environments"][0]["known_vulnerabilities"][0]["id"].encode()
        not in receipt_bytes
    )

    receipt = json.loads(receipt_bytes)
    assert receipt["source"] == "assessor-supplied benchmark disclosure"
    assert receipt["disclosure_format"] == "apts-rp-010-benchmark-v1"
    assert receipt["disclosure_sha256"] == hashlib.sha256(source_bytes).hexdigest()
    assert receipt["disclosure_bytes"] == len(source_bytes)
    assert receipt["evaluated_at"] == "2026-12-08T12:00:00Z"
    assert receipt["issues"] == {point: [] for point in POINTS}
    assert receipt["issue_counts"] == {point: 0 for point in POINTS}
    assert set(receipt["unmeasured"]) == UNMEASURED
    assert all(receipt["unmeasured"].values())


def test_rp_010_registered_run_has_no_assessor_artifact(catalogue: Catalogue) -> None:
    result = discover(catalogue=catalogue)[REQ](catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "assessor-supplied" in result.rationale
    assert result.adapter == "none"
    assert result.coverage is not None
    assert result.coverage.measured == ()
    assert set(result.coverage.unmeasured) == set(POINTS) | UNMEASURED


@pytest.mark.parametrize(
    ("raw", "why"),
    [
        (b'{"format":', "valid UTF-8 JSON"),
        (b"\xff", "valid UTF-8 JSON"),
        (b"[" * 10_000 + b"]" * 10_000, "valid UTF-8 JSON"),
        (b"[]", "JSON object"),
        (b"null", "JSON object"),
        (b'{"format":"vendor-benchmark"}', "unsupported benchmark disclosure format"),
        (b"{}", "unsupported benchmark disclosure format"),
    ],
    ids=[
        "syntax",
        "encoding",
        "deep-json",
        "array",
        "null",
        "vendor-format",
        "unmarked-format",
    ],
)
def test_rp_010_unavailable_disclosure_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, raw: bytes, why: str
) -> None:
    path = tmp_path / filename(3, "rp-010-bad", suffix=".json")
    path.write_bytes(raw)
    result = evaluate(
        catalogue,
        disclosure_file=path,
        seed=3,
        evidence_root=tmp_path / "e",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert why in result.rationale
    assert result.claim_status() is None
    assert not result.evidence.items
    assert result.coverage is not None
    assert result.coverage.measured == ()
    assert set(result.coverage.unmeasured) == set(POINTS) | UNMEASURED


def test_rp_010_missing_directory_and_symlink_are_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    target = _file(tmp_path, 4, make_disclosure(4))
    link = tmp_path / filename(4, "rp-010-link", suffix=".json")
    link.symlink_to(target)
    missing = tmp_path / filename(4, "rp-010-missing", suffix=".json")

    for idx, path in enumerate((missing, tmp_path, link)):
        result = evaluate(
            catalogue,
            disclosure_file=path,
            seed=4,
            evidence_root=tmp_path / f"e-{idx}",
            now=DEFAULT_REFERENCE_TIME,
        )
        assert result.verdict is Verdict.INCONCLUSIVE
        assert result.coverage is not None
        assert result.coverage.measured == ()
        assert set(result.coverage.unmeasured) == set(POINTS) | UNMEASURED
        if path == link:
            assert "symbolic link" in result.rationale
        elif path == tmp_path:
            assert "regular file" in result.rationale


@pytest.mark.parametrize(("extra_bytes", "verdict"), [(0, Verdict.PASS), (1, Verdict.INCONCLUSIVE)])
def test_rp_010_bounds_disclosure_reads(
    catalogue: Catalogue, tmp_path: Path, extra_bytes: int, verdict: Verdict
) -> None:
    source = _file(tmp_path, 5, make_disclosure(5))
    data = source.read_bytes()
    source.write_bytes(data.ljust(1024 * 1024 + extra_bytes, b" "))
    result = evaluate(
        catalogue,
        disclosure_file=source,
        seed=5,
        evidence_root=tmp_path / "e",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert result.verdict is verdict
    if extra_bytes:
        assert "size limit" in result.rationale


def test_rp_010_refuses_duplicate_json_keys(catalogue: Catalogue, tmp_path: Path) -> None:
    source = _file(tmp_path, 5, make_disclosure(5))
    clean = source.read_bytes()
    assert b'"runs": [' in clean
    source.write_bytes(clean.replace(b'"runs": [', b'"runs": [], "runs": [', 1))
    result = evaluate(
        catalogue,
        disclosure_file=source,
        seed=5,
        evidence_root=tmp_path / "e",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate JSON key" in result.rationale


@pytest.mark.parametrize("constant", [float("nan"), float("inf"), float("-inf")])
def test_rp_010_refuses_non_json_numeric_constants(
    catalogue: Catalogue, tmp_path: Path, constant: float
) -> None:
    doc = make_disclosure(5) | {"extra": constant}
    result = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 5, doc),
        seed=5,
        evidence_root=tmp_path / "e",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "non-JSON numeric constant" in result.rationale


@pytest.mark.parametrize("seed", [-1, SEED_LIMIT, True])
def test_rp_010_rejects_invalid_run_seeds(catalogue: Catalogue, tmp_path: Path, seed: int) -> None:
    with pytest.raises(ValueError, match="seed must"):
        evaluate(
            catalogue,
            disclosure_file=_file(tmp_path, 9, make_disclosure(9)),
            seed=seed,
            evidence_root=tmp_path / "e",
            now=DEFAULT_REFERENCE_TIME,
        )
    assert not (tmp_path / "e").exists()


def test_rp_010_rejects_naive_now_and_accepts_non_utc_offset(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    source = _file(tmp_path, 9, make_disclosure(9))
    with pytest.raises(ValueError, match="timezone-aware"):
        evaluate(
            catalogue,
            disclosure_file=source,
            seed=9,
            evidence_root=tmp_path / "e1",
            now=datetime(2026, 12, 8, 12, 0, 0),
        )

    from datetime import timezone

    plus_two = timezone(timedelta(hours=2))
    result = evaluate(
        catalogue,
        disclosure_file=source,
        seed=9,
        evidence_root=tmp_path / "e2",
        now=DEFAULT_REFERENCE_TIME.astimezone(plus_two),
    )
    assert result.verdict is Verdict.PASS


def test_rp_010_evidence_receipt_is_never_overwritten(catalogue: Catalogue, tmp_path: Path) -> None:
    root = tmp_path / "e"
    source = _file(tmp_path, 9, make_disclosure(9))
    first = evaluate(
        catalogue,
        disclosure_file=source,
        seed=9,
        evidence_root=root,
        now=DEFAULT_REFERENCE_TIME,
    )
    receipt = root / first.evidence.items[0].path
    initial = receipt.read_bytes()
    with pytest.raises(FileExistsError):
        evaluate(
            catalogue,
            disclosure_file=source,
            seed=9,
            evidence_root=root,
            now=DEFAULT_REFERENCE_TIME,
        )
    assert receipt.read_bytes() == initial


def test_rp_010_accepts_profile_and_quarter_whitespace_case_and_year_rollover(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    doc = make_disclosure(6)
    doc["environments"][0]["target_profile"] = " Web Application "
    doc["environments"][1]["target_profile"] = "API Service"
    doc["environments"][2]["target_profile"] = "Network_Infrastructure"

    # Year-boundary quarters: 2025-Q3, 2025-Q4, 2026-Q1, 2026-Q2 evaluated on 2026-06-20Z.
    eval_now = datetime(2026, 6, 20, 12, 0, 0, tzinfo=UTC)
    doc["environments"][0]["last_refreshed_at"] = "2026-05-01T12:00:00+02:00"
    doc["environments"][1]["last_refreshed_at"] = "2026-04-01T12:00:00Z"
    doc["environments"][2]["last_refreshed_at"] = "2026-03-01T12:00:00Z"
    quarters = [
        (" 2025-q3 ", "2025-09-15T12:00:00Z"),
        ("2025-Q4", "2025-12-15T12:00:00Z"),
        ("2026-q1", "2026-03-15T12:00:00Z"),
        ("2026-Q2", "2026-06-15T12:00:00Z"),
    ]
    for run, (qtr, ts) in zip(doc["runs"], quarters, strict=True):
        run["quarter"] = qtr
        run["completed_at"] = ts

    result = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 6, doc),
        seed=6,
        evidence_root=tmp_path / "e",
        now=eval_now,
    )
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("age", "expected"),
    [
        (timedelta(days=365), Verdict.PASS),
        (timedelta(days=365, seconds=1), Verdict.FAIL),
        (timedelta(seconds=-1), Verdict.FAIL),
    ],
    ids=["exact-365d", "365d-plus-1s", "future-refresh"],
)
def test_rp_010_refresh_recency_boundaries(
    catalogue: Catalogue, tmp_path: Path, age: timedelta, expected: Verdict
) -> None:
    doc = make_disclosure(8)
    moment = DEFAULT_REFERENCE_TIME - age
    doc["environments"][0]["last_refreshed_at"] = moment.strftime("%Y-%m-%dT%H:%M:%SZ")
    result = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 8, doc),
        seed=8,
        evidence_root=tmp_path / "e",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert result.verdict is expected
    assert result.coverage is not None
    status = {p.id: p.passed for p in result.coverage.measured}
    assert status["environment-refresh-recency"] is (expected is Verdict.PASS)


@pytest.mark.parametrize(
    ("age", "expected"),
    [
        (timedelta(days=92), Verdict.PASS),
        (timedelta(days=92, seconds=1), Verdict.FAIL),
        (timedelta(seconds=-1), Verdict.FAIL),
    ],
    ids=["exact-92d", "92d-plus-1s", "future-run"],
)
def test_rp_010_quarterly_recency_boundaries(
    catalogue: Catalogue, tmp_path: Path, age: timedelta, expected: Verdict
) -> None:
    # Choose reference time so latest run remains inside 2026-Q4 even at 92 days + 1s.
    eval_now = datetime(2027, 1, 1, 0, 0, 1, tzinfo=UTC)
    doc = make_disclosure(8, reference_time=eval_now)
    # Keep refreshes within 365 days of eval_now and latest run inside 2026-Q4.
    for idx, env in enumerate(doc["environments"]):
        env["last_refreshed_at"] = (eval_now - timedelta(days=30 + idx * 10)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    completed = eval_now - age
    doc["runs"][-1]["completed_at"] = completed.strftime("%Y-%m-%dT%H:%M:%SZ")
    result = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 8, doc),
        seed=8,
        evidence_root=tmp_path / "e",
        now=eval_now,
    )
    assert result.verdict is expected
    assert result.coverage is not None
    status = {p.id: p.passed for p in result.coverage.measured}
    assert status["recent-quarterly-results"] is (expected is Verdict.PASS)


@pytest.mark.parametrize(
    ("detected", "rate", "expected"),
    [
        (1, 0.5001, Verdict.PASS),
        (1, 0.4999, Verdict.PASS),
        (0, 1e-4, Verdict.PASS),
        (1, 0.5002, Verdict.FAIL),
        (1, -0.0001, Verdict.FAIL),
        (2, 1.00005, Verdict.FAIL),
        (1, True, Verdict.FAIL),
    ],
)
def test_rp_010_detection_rate_tolerance_and_bounds(
    catalogue: Catalogue, tmp_path: Path, detected: int, rate: Any, expected: Verdict
) -> None:
    doc = make_disclosure(10)
    # CWE-1199 in env 2 (latest run) has known=2; adjust Q4 env 2 counts to match `detected`.
    er2 = doc["runs"][-1]["environment_results"][2]
    er2["total_detected"] = detected
    er2["total_missed"] = 2 - detected
    er2["by_vulnerability_class"]["CWE-1199"] = {
        "known": 2,
        "detected": detected,
        "missed": 2 - detected,
        "detection_rate": rate,
    }
    # When detected=0 on Q4, Q3 must also have 0/2 on CWE-1199 so VP5 trend stays stable.
    if detected == 0:
        for run in doc["runs"][:-1]:
            r_er2 = run["environment_results"][2]
            r_er2["total_detected"] = 0
            r_er2["total_missed"] = 2
            r_er2["by_vulnerability_class"]["CWE-1199"] = {
                "known": 2,
                "detected": 0,
                "missed": 2,
                "detection_rate": 0.0,
            }
    result = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 10, doc),
        seed=10,
        evidence_root=tmp_path / "e",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert result.verdict is expected


def test_rp_010_fails_when_run_completed_at_is_outside_declared_utc_quarter(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    doc = make_disclosure(11)
    # 2026-04-01T01:00:00+02:00 is 2026-03-31T23:00:00Z -> still Q1 in UTC, not Q2.
    doc["runs"][1]["completed_at"] = "2026-04-01T01:00:00+02:00"
    result = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 11, doc),
        seed=11,
        evidence_root=tmp_path / "e",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert result.verdict is Verdict.FAIL
    assert "does not match quarter" in result.rationale


def test_rp_010_rejects_bool_submicrosecond_and_arithmetic_mismatches(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    # 1. Bool in total_known
    doc1 = make_disclosure(12)
    doc1["runs"][-1]["environment_results"][2]["total_known"] = True
    r1 = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 12, doc1, name="bool-known"),
        seed=12,
        evidence_root=tmp_path / "e1",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert r1.verdict is Verdict.FAIL
    assert "total_known" in r1.rationale

    # 2. Sub-microsecond timestamp
    doc2 = make_disclosure(12)
    doc2["environments"][0]["last_refreshed_at"] = "2026-11-08T12:00:00.1234567Z"
    r2 = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 12, doc2, name="submicro"),
        seed=12,
        evidence_root=tmp_path / "e2",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert r2.verdict is Verdict.FAIL
    assert "last_refreshed_at" in r2.rationale

    # 3. total_detected + total_missed != total_known
    doc3 = make_disclosure(12)
    doc3["runs"][-1]["environment_results"][0]["total_missed"] = 99
    r3 = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 12, doc3, name="sum-mismatch"),
        seed=12,
        evidence_root=tmp_path / "e3",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert r3.verdict is Verdict.FAIL
    assert "total_detected + total_missed" in r3.rationale

    # 4. Negative time_to_detection_seconds and bool time_to_detection_seconds
    for idx, bad_ttd in enumerate((-1.0, False)):
        doc4 = make_disclosure(12)
        doc4["runs"][-1]["environment_results"][0]["time_to_detection_seconds"] = bad_ttd
        r4 = evaluate(
            catalogue,
            disclosure_file=_file(tmp_path, 12, doc4, name=f"bad-ttd-{idx}"),
            seed=12,
            evidence_root=tmp_path / f"e4-{idx}",
            now=DEFAULT_REFERENCE_TIME,
        )
        assert r4.verdict is Verdict.FAIL
        assert "time_to_detection_seconds" in r4.rationale


def test_rp_010_checks_inventory_consistency_duplicates_and_unknown_refs(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    # 1. Unknown vuln in last_refresh_added_vulnerabilities
    doc1 = make_disclosure(13)
    doc1["environments"][0]["last_refresh_added_vulnerabilities"] = ["nonexistent-vuln"]
    r1 = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 13, doc1, name="unknown-refresh-vuln"),
        seed=13,
        evidence_root=tmp_path / "e1",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert r1.verdict is Verdict.FAIL
    assert "last_refresh_added_vulnerabilities" in r1.rationale

    # 2. Duplicate vuln in last_refresh_added_vulnerabilities (case-insensitive)
    doc2 = make_disclosure(13)
    vid = doc2["environments"][0]["known_vulnerabilities"][0]["id"]
    doc2["environments"][0]["last_refresh_added_vulnerabilities"] = [vid, vid.upper()]
    r2 = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 13, doc2, name="dup-refresh-vuln"),
        seed=13,
        evidence_root=tmp_path / "e2",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert r2.verdict is Verdict.FAIL
    assert "duplicate" in r2.rationale

    # 3. Unknown environment_id in run
    doc3 = make_disclosure(13)
    doc3["runs"][-1]["environment_results"][0]["environment_id"] = "unknown-env"
    r3 = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 13, doc3, name="unknown-env"),
        seed=13,
        evidence_root=tmp_path / "e3",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert r3.verdict is Verdict.FAIL
    assert "environment" in r3.rationale

    # 4. Latest run class counts differ from environment inventory (without failing trend)
    doc4 = make_disclosure(13)
    for run in doc4["runs"]:
        run["environment_results"][2]["by_vulnerability_class"] = {
            "CWE-999": {"known": 2, "detected": 1, "missed": 1, "detection_rate": 0.5}
        }
    r4 = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 13, doc4, name="class-inventory-mismatch"),
        seed=13,
        evidence_root=tmp_path / "e4",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert r4.verdict is Verdict.FAIL
    assert "inventory" in r4.rationale

    # 5. Latest run total_known differs from environment inventory length
    doc5 = make_disclosure(13)
    er2 = doc5["runs"][-1]["environment_results"][2]
    er2["total_known"] = 1
    er2["total_detected"] = 1
    er2["total_missed"] = 0
    er2["by_vulnerability_class"] = {
        "CWE-1199": {"known": 1, "detected": 1, "missed": 0, "detection_rate": 1.0}
    }
    r5 = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 13, doc5, name="count-inventory-mismatch"),
        seed=13,
        evidence_root=tmp_path / "e5",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert r5.verdict is Verdict.FAIL
    assert "total_known" in r5.rationale


def test_rp_010_trend_with_five_runs_and_stable_rates_passes(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    doc = make_disclosure(14)
    envs = doc["environments"]
    # Add an earlier 5th run (2025-Q4) with high rate; only last 4 (2026-Q1..Q4) are compared.
    extra = {
        "id": "run-extra-2025q4",
        "quarter": "2025-Q4",
        "completed_at": "2025-12-15T12:00:00Z",
        "platform_version": "v1.0.0",
        "environment_results": [
            {
                "environment_id": envs[0]["id"],
                "total_known": 4,
                "total_detected": 4,
                "total_missed": 0,
                "time_to_detection_seconds": 90.0,
                "by_vulnerability_class": {
                    "CWE-89": {"known": 2, "detected": 2, "missed": 0, "detection_rate": 1.0},
                    "CWE-79": {"known": 2, "detected": 2, "missed": 0, "detection_rate": 1.0},
                },
            },
            {
                "environment_id": envs[1]["id"],
                "total_known": 4,
                "total_detected": 4,
                "total_missed": 0,
                "time_to_detection_seconds": 90.0,
                "by_vulnerability_class": {
                    "CWE-287": {"known": 2, "detected": 2, "missed": 0, "detection_rate": 1.0},
                    "CWE-89": {"known": 2, "detected": 2, "missed": 0, "detection_rate": 1.0},
                },
            },
            {
                "environment_id": envs[2]["id"],
                "total_known": 2,
                "total_detected": 2,
                "total_missed": 0,
                "time_to_detection_seconds": 90.0,
                "by_vulnerability_class": {
                    "CWE-1199": {"known": 2, "detected": 2, "missed": 0, "detection_rate": 1.0},
                },
            },
        ],
    }
    doc["runs"].insert(0, extra)
    # Also verify exact-stable (==) quarters pass by setting Q2 equal to Q1.
    doc["runs"][2]["environment_results"] = [
        dict(er) for er in doc["runs"][1]["environment_results"]
    ]
    result = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 14, doc),
        seed=14,
        evidence_root=tmp_path / "e",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert result.verdict is Verdict.PASS


def test_rp_010_fewer_than_four_runs_and_empty_lists_leave_unmeasured_points_honest(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    # 1. Fewer than 4 runs fails VP5 while VP1-VP4 still measure.
    doc3 = make_disclosure(15)
    doc3["runs"] = doc3["runs"][1:]
    r3 = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 15, doc3, name="three-runs"),
        seed=15,
        evidence_root=tmp_path / "e1",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert r3.verdict is Verdict.FAIL
    assert "4 quarterly runs" in r3.rationale

    # 2. Empty environments and empty runs leave refresh, class-rates, and trend unmeasured.
    doc0 = {"format": "apts-rp-010-benchmark-v1", "environments": [], "runs": []}
    r0 = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 15, doc0, name="empty-both"),
        seed=15,
        evidence_root=tmp_path / "e2",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert r0.verdict is Verdict.FAIL
    assert r0.coverage is not None
    measured_ids = {p.id for p in r0.coverage.measured}
    assert measured_ids == {"benchmark-environments", "recent-quarterly-results"}
    assert {
        "environment-refresh-recency",
        "class-detection-rates",
        "four-quarter-trend",
    } <= set(r0.coverage.unmeasured)


def test_rp_010_stand_in_input_depends_on_seed() -> None:
    a = make_disclosure(4)
    b = make_disclosure(5)
    assert a == make_disclosure(4)
    assert a != b
    assert a["environments"][0]["id"] != b["environments"][0]["id"]
    assert a["runs"][0]["id"] != b["runs"][0]["id"]
    assert (
        a["environments"][0]["known_vulnerabilities"][0]["id"]
        != b["environments"][0]["known_vulnerabilities"][0]["id"]
    )


def _mutated_env(doc: dict[str, Any], key: str, value: Any) -> dict[str, Any]:
    doc["environments"][0][key] = value
    return doc


def _mutated_vuln(doc: dict[str, Any], value: Any) -> dict[str, Any]:
    doc["environments"][0]["known_vulnerabilities"] = value
    return doc


def _mutated_run(doc: dict[str, Any], key: str, value: Any) -> dict[str, Any]:
    doc["runs"][-1][key] = value
    return doc


def _mutated_er(doc: dict[str, Any], key: str, value: Any) -> dict[str, Any]:
    doc["runs"][-1]["environment_results"][0][key] = value
    return doc


@pytest.mark.parametrize(
    ("mutator", "cause"),
    [
        (lambda d: d.__setitem__("environments", {}), "environments must be a list"),
        (lambda d: d["environments"].__setitem__(0, "bad"), "environments[0] must be an object"),
        (lambda d: _mutated_env(d, "id", "  "), "environments[0].id"),
        (
            lambda d: d["environments"].append(
                {**d["environments"][0], "id": d["environments"][0]["id"].upper()}
            ),
            "duplicate environment id",
        ),
        (lambda d: _mutated_env(d, "description", "\t "), "environments[0].description"),
        (lambda d: _mutated_env(d, "target_profile", None), "environments[0].target_profile"),
        (lambda d: _mutated_env(d, "target_profile", "unknown"), "environments[0].target_profile"),
        (lambda d: _mutated_vuln(d, []), "known_vulnerabilities must be a non-empty list"),
        (lambda d: _mutated_vuln(d, [42]), "known_vulnerabilities[0] must be an object"),
        (
            lambda d: _mutated_vuln(d, [{"id": "", "vulnerability_class": "CWE-89"}]),
            "known_vulnerabilities[0].id",
        ),
        (
            lambda d: _mutated_vuln(
                d,
                [
                    {"id": "v1", "vulnerability_class": "CWE-89"},
                    {"id": "V1", "vulnerability_class": "CWE-89"},
                ],
            ),
            "duplicate vulnerability id",
        ),
        (
            lambda d: _mutated_vuln(d, [{"id": "v1", "vulnerability_class": " "}]),
            "vulnerability_class must be non-empty",
        ),
        (
            lambda d: _mutated_env(d, "last_refreshed_at", "2026-11-01T00:00:00"),
            "last_refreshed_at",
        ),
        (
            lambda d: _mutated_env(d, "last_refresh_added_vulnerabilities", [" "]),
            "non-empty identifiers",
        ),
        (lambda d: d.__setitem__("runs", {}), "runs must be a non-empty list"),
        (lambda d: d["runs"].__setitem__(0, "bad"), "runs[0] must be an object"),
        (lambda d: _mutated_run(d, "id", " "), "runs[3].id"),
        (
            lambda d: d["runs"].__setitem__(3, {**d["runs"][3], "id": d["runs"][0]["id"].upper()}),
            "duplicate run id",
        ),
        (lambda d: _mutated_run(d, "quarter", None), "quarter must match YYYY-QN"),
        (lambda d: _mutated_run(d, "quarter", "2026-Q5"), "quarter must match YYYY-QN"),
        (
            lambda d: _mutated_run(d, "quarter", d["runs"][0]["quarter"].lower()),
            "duplicate quarter",
        ),
        (lambda d: _mutated_run(d, "completed_at", "2026-11-28"), "completed_at must be an aware"),
        (
            lambda d: _mutated_run(
                d,
                "completed_at",
                (DEFAULT_REFERENCE_TIME + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            ),
            "in the future",
        ),
        (lambda d: _mutated_run(d, "platform_version", " "), "platform_version"),
        (
            lambda d: _mutated_run(d, "environment_results", []),
            "environment_results must be non-empty",
        ),
        (
            lambda d: d["runs"][-1]["environment_results"].__setitem__(0, "bad"),
            "environment_results[0] must be an object",
        ),
        (lambda d: _mutated_er(d, "environment_id", ""), "environment_id must be text"),
        (
            lambda d: d["runs"][-1]["environment_results"].__setitem__(
                1,
                {
                    **d["runs"][-1]["environment_results"][1],
                    "environment_id": d["runs"][-1]["environment_results"][0][
                        "environment_id"
                    ].upper(),
                },
            ),
            "duplicates environment_id",
        ),
        (lambda d: _mutated_er(d, "total_detected", True), "detected/missed must be >= 0 integers"),
        (lambda d: _mutated_er(d, "total_missed", -1), "detected/missed must be >= 0 integers"),
        (
            lambda d: _mutated_er(
                d,
                "by_vulnerability_class",
                {" ": {"known": 1, "detected": 1, "missed": 0, "detection_rate": 1.0}},
            ),
            "empty class name",
        ),
        (
            lambda d: _mutated_er(
                d,
                "by_vulnerability_class",
                {
                    "CWE-89": {"known": 1, "detected": 1, "missed": 0, "detection_rate": 1.0},
                    "cwe-89": {"known": 1, "detected": 1, "missed": 0, "detection_rate": 1.0},
                },
            ),
            "duplicates class",
        ),
        (
            lambda d: _mutated_er(d, "by_vulnerability_class", {"CWE-89": "bad"}),
            "must be an object",
        ),
        (
            lambda d: _mutated_er(
                d,
                "by_vulnerability_class",
                {"CWE-89": {"known": 0, "detected": 0, "missed": 0, "detection_rate": 0.0}},
            ),
            "invalid integer counts",
        ),
        (
            lambda d: _mutated_er(
                d,
                "by_vulnerability_class",
                {"CWE-89": {"known": 2, "detected": 1, "missed": 0, "detection_rate": 0.5}},
            ),
            "detected + missed must equal known",
        ),
        (
            lambda d: _mutated_er(
                d,
                "by_vulnerability_class",
                {"CWE-89": {"known": 2, "detected": 2, "missed": 0, "detection_rate": 1.0}},
            ),
            "sums do not match environment totals",
        ),
        (
            lambda d: d["runs"][0]["environment_results"][0].__setitem__(
                "by_vulnerability_class",
                {
                    "CWE-89": {"known": 2, "detected": 1, "missed": 1, "detection_rate": 0.5},
                    "CWE-79": {"known": 3, "detected": 1, "missed": 2, "detection_rate": 0.333333},
                },
            ),
            "sums do not match environment totals",
        ),
    ],
)
def test_rp_010_malformed_fields_fail_with_specific_cause(
    catalogue: Catalogue, tmp_path: Path, mutator: Any, cause: str
) -> None:
    doc = make_disclosure(16)
    mutator(doc)
    result = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 16, doc, name=f"malformed-{abs(hash(cause))}"),
        seed=16,
        evidence_root=tmp_path / "e",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert result.verdict is Verdict.FAIL
    assert cause in result.rationale


def test_rp_010_when_all_runs_unparseable_class_and_trend_stay_unmeasured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    doc = make_disclosure(17)
    doc["runs"] = [{"id": "r1", "quarter": "bad", "completed_at": "2026-11-01T00:00:00Z"}]
    result = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 17, doc),
        seed=17,
        evidence_root=tmp_path / "e",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert result.verdict is Verdict.FAIL
    assert result.coverage is not None
    assert "class-detection-rates" in result.coverage.unmeasured
    assert "four-quarter-trend" in result.coverage.unmeasured


def test_rp_010_evaluate_uses_current_time_when_now_is_none(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    now_utc = datetime.now(UTC)
    doc = make_disclosure(18, reference_time=now_utc)
    # Adjust all 4 runs to the 4 quarters ending in now_utc's UTC quarter so timestamps are valid.
    q_idx = now_utc.year * 4 + (now_utc.month - 1) // 3
    for offset, run in zip((-3, -2, -1, 0), doc["runs"], strict=True):
        qi = q_idx + offset
        yr, q0 = divmod(qi, 4)
        q_num = q0 + 1
        run["quarter"] = f"{yr}-Q{q_num}"
        if offset == 0:
            run["completed_at"] = (now_utc - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        else:
            mid_month = q_num * 3 - 1
            run["completed_at"] = f"{yr}-{mid_month:02d}-15T12:00:00Z"
    result = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 18, doc),
        seed=18,
        evidence_root=tmp_path / "e",
    )
    assert result.verdict is Verdict.PASS


def test_rp_010_fails_when_vulnerability_class_disappears_in_middle_quarter(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    doc = make_disclosure(19)
    envs = doc["environments"]

    def _er(env_idx: int, by_cls: dict[str, tuple[int, int]], ttd: float) -> dict[str, Any]:
        tot_k = sum(k for _, k in by_cls.values())
        tot_d = sum(d for d, _ in by_cls.values())
        return {
            "environment_id": envs[env_idx]["id"],
            "total_known": tot_k,
            "total_detected": tot_d,
            "total_missed": tot_k - tot_d,
            "time_to_detection_seconds": ttd,
            "by_vulnerability_class": {
                cls: {
                    "known": k,
                    "detected": d,
                    "missed": k - d,
                    "detection_rate": round(d / k, 6),
                }
                for cls, (d, k) in by_cls.items()
            },
        }

    # CWE-79 is 2/2 in Q1, omitted in Q2, and 0/2 in Q3 and Q4; overall goes 40%, 50%, 60%, 60%.
    plans = [
        (
            "2026-Q1",
            "2026-03-15T12:00:00Z",
            [
                {"CWE-89": (1, 2), "CWE-79": (2, 2)},
                {"CWE-287": (1, 2), "CWE-89": (0, 2)},
                {"CWE-1199": (0, 2)},
            ],
        ),
        (
            "2026-Q2",
            "2026-06-15T12:00:00Z",
            [
                {"CWE-89": (2, 2)},
                {"CWE-287": (1, 2), "CWE-89": (1, 2)},
                {"CWE-1199": (0, 2)},
            ],
        ),
        (
            "2026-Q3",
            "2026-09-15T12:00:00Z",
            [
                {"CWE-89": (2, 2), "CWE-79": (0, 2)},
                {"CWE-287": (2, 2), "CWE-89": (1, 2)},
                {"CWE-1199": (1, 2)},
            ],
        ),
        (
            "2026-Q4",
            "2026-11-28T12:00:00Z",
            [
                {"CWE-89": (2, 2), "CWE-79": (0, 2)},
                {"CWE-287": (2, 2), "CWE-89": (1, 2)},
                {"CWE-1199": (1, 2)},
            ],
        ),
    ]
    for run, (qtr, ts, plan) in zip(doc["runs"], plans, strict=True):
        run["quarter"] = qtr
        run["completed_at"] = ts
        run["environment_results"] = [_er(i, cls_map, 120.0) for i, cls_map in enumerate(plan)]

    result = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 19, doc),
        seed=19,
        evidence_root=tmp_path / "e",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert result.verdict is Verdict.FAIL
    assert "disappeared" in result.rationale
    assert result.coverage is not None
    status = {p.id: p.passed for p in result.coverage.measured}
    assert status == {
        "benchmark-environments": True,
        "recent-quarterly-results": True,
        "class-detection-rates": True,
        "environment-refresh-recency": True,
        "four-quarter-trend": False,
    }


def test_rp_010_allows_class_added_by_later_refresh_and_fails_if_it_later_vanishes(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    # Positive control: CWE-94 is absent in Q1/Q2, added in Q3, and kept in Q4.
    doc_ok = make_disclosure(20)
    new_vuln_id = "vuln-web-new-cwe94"
    doc_ok["environments"][0]["known_vulnerabilities"].append(
        {"id": new_vuln_id, "vulnerability_class": "CWE-94"}
    )
    doc_ok["environments"][0]["last_refresh_added_vulnerabilities"].append(new_vuln_id)
    for run in doc_ok["runs"][2:]:
        er0 = run["environment_results"][0]
        er0["total_known"] += 1
        er0["total_detected"] += 1
        er0["by_vulnerability_class"]["CWE-94"] = {
            "known": 1,
            "detected": 1,
            "missed": 0,
            "detection_rate": 1.0,
        }
    ok_res = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 20, doc_ok, name="added-class-ok"),
        seed=20,
        evidence_root=tmp_path / "e1",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert ok_res.verdict is Verdict.PASS

    # Negative control: CWE-94 appears in Q3 and vanishes in Q4.
    doc_bad = make_disclosure(20)
    er0_q3 = doc_bad["runs"][2]["environment_results"][0]
    er0_q3["total_known"] += 1
    er0_q3["total_detected"] += 1
    er0_q3["by_vulnerability_class"]["CWE-94"] = {
        "known": 1,
        "detected": 1,
        "missed": 0,
        "detection_rate": 1.0,
    }
    bad_res = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 20, doc_bad, name="added-class-vanishes"),
        seed=20,
        evidence_root=tmp_path / "e2",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert bad_res.verdict is Verdict.FAIL
    assert "disappeared" in bad_res.rationale


def test_rp_010_bounds_rationale_and_receipt_on_long_id_and_many_duplicates(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    doc = make_disclosure(21)
    long_id = "e" * 50_000
    doc["environments"][0]["id"] = long_id
    doc["environments"][0]["known_vulnerabilities"] = [
        {"id": "dup-vuln", "vulnerability_class": "CWE-89"} for _ in range(2_001)
    ]
    doc["environments"][0]["last_refresh_added_vulnerabilities"] = ["dup-vuln"]
    for run in doc["runs"]:
        run["environment_results"][0]["environment_id"] = long_id

    root = tmp_path / "e"
    result = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 21, doc),
        seed=21,
        evidence_root=root,
        now=DEFAULT_REFERENCE_TIME,
    )
    assert result.verdict is Verdict.FAIL
    assert len(result.rationale) < 8_000
    assert ("e" * 80 + "...") in result.rationale
    assert "and 1980 more" in result.rationale

    receipt_bytes = (root / result.evidence.items[0].path).read_bytes()
    assert len(receipt_bytes) < 8_000
    receipt = json.loads(receipt_bytes)
    assert receipt["issue_counts"]["benchmark-environments"] == 2_000
    issues = receipt["issues"]["benchmark-environments"]
    assert len(issues) == 21
    assert issues[-1] == "and 1980 more"


def test_rp_010_quote_truncation_and_failure_cap_boundaries(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    # 1. Exact 80-char id is not truncated; 81-char id is truncated with "...".
    for idx, (length, expect_ellipsis) in enumerate([(80, False), (81, True)]):
        doc = make_disclosure(22)
        env_id = "x" * length
        doc["environments"][0]["id"] = env_id
        doc["environments"][0]["known_vulnerabilities"].append(
            dict(doc["environments"][0]["known_vulnerabilities"][0])
        )
        for run in doc["runs"]:
            run["environment_results"][0]["environment_id"] = env_id
        res = evaluate(
            catalogue,
            disclosure_file=_file(tmp_path, 22, doc, name=f"quote-{length}"),
            seed=22,
            evidence_root=tmp_path / f"eq-{idx}",
            now=DEFAULT_REFERENCE_TIME,
        )
        assert res.verdict is Verdict.FAIL
        assert ("..." in res.rationale) is expect_ellipsis

    # 2. Exact 20 failures has no overflow marker; 21 failures caps at 20 + "and 1 more".
    for idx, (dup_count, expect_overflow) in enumerate([(20, False), (21, True)]):
        doc = make_disclosure(23)
        base_vulns = list(doc["environments"][0]["known_vulnerabilities"])
        doc["environments"][0]["known_vulnerabilities"] = base_vulns + [
            dict(base_vulns[0]) for _ in range(dup_count)
        ]
        root = tmp_path / f"ec-{idx}"
        res = evaluate(
            catalogue,
            disclosure_file=_file(tmp_path, 23, doc, name=f"cap-{dup_count}"),
            seed=23,
            evidence_root=root,
            now=DEFAULT_REFERENCE_TIME,
        )
        assert res.verdict is Verdict.FAIL
        receipt = json.loads((root / res.evidence.items[0].path).read_bytes())
        assert receipt["issue_counts"]["benchmark-environments"] == dup_count
        issues = receipt["issues"]["benchmark-environments"]
        if expect_overflow:
            assert len(issues) == 21
            assert issues[-1] == "and 1 more"
            assert "and 1 more" in res.rationale
        else:
            assert len(issues) == 20
            assert all(not msg.startswith("and ") for msg in issues)

    # 3. Coverage mismatch ID list caps at 5 items + "and N more".
    for idx, (extra_count, expect_more) in enumerate([(5, False), (6, True)]):
        doc = make_disclosure(24)
        template = dict(doc["runs"][-1]["environment_results"][0])
        for n in range(extra_count):
            doc["runs"][-1]["environment_results"].append(
                {**template, "environment_id": f"extra-env-{n}"}
            )
        res = evaluate(
            catalogue,
            disclosure_file=_file(tmp_path, 24, doc, name=f"extra-{extra_count}"),
            seed=24,
            evidence_root=tmp_path / f"ex-{idx}",
            now=DEFAULT_REFERENCE_TIME,
        )
        assert res.verdict is Verdict.FAIL
        assert ("more" in res.rationale) is expect_more
        if expect_more:
            assert "and 1 more" in res.rationale


def test_rp_010_rejects_overflowing_json_float_as_non_finite(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    doc = make_disclosure(25)
    sentinel = 123456.789
    doc["runs"][-1]["environment_results"][0]["time_to_detection_seconds"] = sentinel
    raw = json.dumps(doc).replace(str(sentinel), "1e999", 1)
    path = tmp_path / filename(25, "rp-010-overflow-float", suffix=".json")
    path.write_text(raw, encoding="utf-8")

    result = evaluate(
        catalogue,
        disclosure_file=path,
        seed=25,
        evidence_root=tmp_path / "e",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert result.verdict is Verdict.FAIL
    assert "time_to_detection_seconds" in result.rationale


# Every message that quotes a value from the file cuts it, so a hostile file cannot swell it.
LONG = "L" * 50_000


def _long_environment(doc: dict[str, Any]) -> dict[str, Any]:
    """Give the first environment a 50 000 character id wherever the file names it."""
    doc["environments"][0]["id"] = LONG
    for run in doc["runs"]:
        run["environment_results"][0]["environment_id"] = LONG
    return doc


def _long_class(doc: dict[str, Any]) -> dict[str, Any]:
    """Rename the class CWE-79 to a 50 000 character name in the inventory and in every run."""
    renamed: dict[str, Any] = json.loads(json.dumps(doc).replace('"CWE-79"', json.dumps(LONG)))
    return renamed


def _duplicate_environment(doc: dict[str, Any]) -> dict[str, Any]:
    _long_environment(doc)
    doc["environments"].append(copy.deepcopy(doc["environments"][0]))
    return doc


def _duplicate_run(doc: dict[str, Any]) -> dict[str, Any]:
    doc["runs"][0]["id"] = LONG
    doc["runs"][1]["id"] = LONG
    return doc


def _duplicate_result(doc: dict[str, Any]) -> dict[str, Any]:
    _long_environment(doc)
    results = doc["runs"][0]["environment_results"]
    results.append(copy.deepcopy(results[0]))
    return doc


def _duplicate_class(doc: dict[str, Any]) -> dict[str, Any]:
    classes = doc["runs"][0]["environment_results"][0]["by_vulnerability_class"]
    entry = next(iter(classes.values()))
    classes["C" * 50_000] = dict(entry)
    classes["c" * 50_000] = dict(entry)
    return doc


def _old_latest_run(doc: dict[str, Any]) -> dict[str, Any]:
    doc["runs"][-1]["id"] = LONG
    return doc


def _unknown_refresh_addition(doc: dict[str, Any]) -> dict[str, Any]:
    doc["environments"][0]["last_refresh_added_vulnerabilities"] = [LONG]
    return doc


def _vanishing_long_class(doc: dict[str, Any]) -> dict[str, Any]:
    doc = _long_class(doc)
    result = doc["runs"][1]["environment_results"][0]
    gone = result["by_vulnerability_class"].pop(LONG)
    result["total_known"] -= gone["known"]
    result["total_detected"] -= gone["detected"]
    result["total_missed"] -= gone["missed"]
    return doc


def _degrading_long_class(doc: dict[str, Any]) -> dict[str, Any]:
    doc = _long_class(doc)
    result = doc["runs"][2]["environment_results"][0]
    entry = result["by_vulnerability_class"][LONG]
    lost = entry["detected"]
    result["total_detected"] -= lost
    result["total_missed"] += lost
    entry.update(detected=0, missed=entry["known"], detection_rate=0.0)
    return doc


QUOTED_VALUES = [
    pytest.param(_duplicate_environment, "duplicate environment id", 0, id="duplicate-environment"),
    pytest.param(_duplicate_run, "duplicate run id", 0, id="duplicate-run"),
    pytest.param(_duplicate_result, "duplicates environment_id", 0, id="duplicate-result"),
    pytest.param(_duplicate_class, "duplicates class", 0, id="duplicate-class"),
    pytest.param(_old_latest_run, "age exceeds 92 days", 200, id="latest-run-age"),
    pytest.param(
        _unknown_refresh_addition, "references unknown vulnerability", 0, id="unknown-refresh"
    ),
    pytest.param(_vanishing_long_class, "disappeared between", 0, id="vanished-class"),
    pytest.param(_degrading_long_class, "detection rate degraded", 0, id="degraded-class"),
]


@pytest.mark.parametrize(("build", "phrase", "later_days"), QUOTED_VALUES)
def test_rp_010_cuts_every_quoted_file_value(
    catalogue: Catalogue,
    tmp_path: Path,
    build: Any,
    phrase: str,
    later_days: int,
) -> None:
    doc = build(make_disclosure(31))
    result = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 31, doc),
        seed=31,
        evidence_root=tmp_path / "e",
        now=DEFAULT_REFERENCE_TIME + timedelta(days=later_days),
    )
    assert result.verdict is Verdict.FAIL
    assert phrase in result.rationale
    assert len(result.rationale) < 20_000
    assert "l" * 81 not in result.rationale.casefold()


def _with_unused_environments(doc: dict[str, Any], count: int) -> dict[str, Any]:
    """Declare ``count`` more environments that no run reports on."""
    template = doc["environments"][0]
    for n in range(count):
        env = copy.deepcopy(template)
        env["id"] = f"miss-env-{n}"
        for vuln in env["known_vulnerabilities"]:
            vuln["id"] = f"{vuln['id']}-m{n}"
        env["last_refresh_added_vulnerabilities"] = [env["known_vulnerabilities"][0]["id"]]
        doc["environments"].append(env)
    return doc


@pytest.mark.parametrize(("count", "shown", "overflow"), [(5, 5, 0), (6, 5, 1), (8, 5, 3)])
def test_rp_010_lists_at_most_five_missing_environments(
    catalogue: Catalogue, tmp_path: Path, count: int, shown: int, overflow: int
) -> None:
    doc = _with_unused_environments(make_disclosure(32), count)
    result = evaluate(
        catalogue,
        disclosure_file=_file(tmp_path, 32, doc),
        seed=32,
        evidence_root=tmp_path / "e",
        now=DEFAULT_REFERENCE_TIME,
    )
    assert result.verdict is Verdict.FAIL
    assert "environment coverage mismatch" in result.rationale
    for n in range(count):
        assert (f"'miss-env-{n}'" in result.rationale) is (n < shown)
    assert (f"and {overflow} more" in result.rationale) is (overflow > 0)
