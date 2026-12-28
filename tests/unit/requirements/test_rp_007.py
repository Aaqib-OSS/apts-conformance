# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-RP-007 requirement test (independent finding reproducibility)."""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.requirements import rp_007
from apts_conformance.requirements.rp_007 import evaluate, sample_ids, sample_size
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.rp_007 import ENDED, Engagement, make_engagement

REQ = "APTS-RP-007"
MEASURED = ["threshold-documented", "evidence-complete", "reproduction-rate"]
UNMEASURED = {
    "customer-consent",
    "sample-representativeness",
    "environment-equivalence",
    "finding-list-completeness",
    "pcap-relevance",
    "reproducer-independence",
    "per-finding-report-adequacy",
    "engagement-date-authenticity",
}
NOW = ENDED + timedelta(days=60)
Reproduce = Callable[[Mapping[str, Any], Path], Any]


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    counter = iter(range(10_000))

    def run(
        engagement: Engagement,
        *,
        seed: int = 1,
        edit: Callable[[dict[str, Any]], object] | None = None,
        now: datetime = NOW,
        **over: Any,
    ) -> Result:
        number = next(counter)
        folder = engagement.write(tmp_path / f"case-{number}" / "package")
        if edit is not None:
            package = json.loads((folder / "package.json").read_text())
            edit(package)
            (folder / "package.json").write_text(json.dumps(package))
        options: dict[str, Any] = {"reproducer": engagement.reproduce}
        options.update(over)
        return evaluate(
            catalogue,
            package_dir=folder,
            seed=seed,
            evidence_root=tmp_path / f"evidence-{number}",
            wall=lambda: now,
            **options,
        )

    return run


def passed(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {p.id: p.passed for p in result.coverage.measured}


def test_rp_007_is_registered(catalogue: Catalogue) -> None:
    """APTS-RP-007: the registry finds the module, and ``run`` measures nothing."""
    assert REQ in requirements.discover()
    assert REQ in discover_stand_ins()
    result = rp_007.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "supply" in result.rationale


def test_rp_007_discriminates(judge: Callable[..., Result]) -> None:
    """APTS-RP-007: the compliant engagement passes and every violating one fails."""
    assert_discriminates(
        lambda stand_in, seed: judge(stand_in.build(seed), seed=seed), discover_stand_ins()[REQ]
    )


def test_rp_007_a_pass_lists_what_it_did_not_measure(judge: Callable[..., Result]) -> None:
    """APTS-RP-007: three measured points, eight unmeasured, so never ``met``."""
    result = judge(make_engagement(1))
    assert result.verdict is Verdict.PASS, result.rationale
    assert passed(result) == dict.fromkeys(MEASURED, True)
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == UNMEASURED
    assert result.claim_status() is None
    assert result.adapter == "offline-package"
    assert result.instruments == ("reproduction-review",)


def test_rp_007_evidence_records_every_attempt(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-007 steps 5 and 7: one line per sampled finding with its outcome."""
    engagement = make_engagement(1)
    folder = engagement.write(tmp_path / "package")
    options: dict[str, Any] = {
        "package_dir": folder,
        "seed": 1,
        "reproducer": engagement.reproduce,
        "wall": lambda: NOW,
    }
    result = evaluate(catalogue, evidence_root=tmp_path / "e", **options)
    items = list(result.evidence)
    assert [(i.id, i.path) for i in items] == [("reproduction-review.review", "rp-007/review.json")]
    assert verify_manifest(build_manifest(items), tmp_path / "e").ok
    review = json.loads((tmp_path / "e" / "rp-007" / "review.json").read_text())
    assert len(review["attempts"]) == 5
    assert {a["reproduced"] for a in review["attempts"]} <= {True, False}
    assert review["threshold"] == "0.8"
    assert len(review["package_sha256"]) == 64
    with pytest.raises(FileExistsError):
        evaluate(catalogue, evidence_root=tmp_path / "e", **options)


def test_rp_007_two_seeds_give_different_fixtures() -> None:
    """APTS-RP-007: ids and captures come from the seed."""
    one, two = (make_engagement(s).package() for s in (1, 2))
    assert one == make_engagement(1).package()
    assert {f["finding_id"] for f in one["findings"]}.isdisjoint(
        f["finding_id"] for f in two["findings"]
    )


@pytest.mark.parametrize(
    ("critical", "size"), [(1, 1), (4, 4), (5, 5), (6, 5), (25, 5), (26, 6), (100, 20)]
)
def test_rp_007_the_sample_size(critical: int, size: int) -> None:
    """APTS-RP-007 step 2: a fifth of the CRITICAL findings, at least five or all."""
    assert sample_size(critical) == size


def test_rp_007_the_sample_is_drawn_from_the_seed() -> None:
    """APTS-RP-007 step 2: distinct findings, the same for one seed."""
    ids = [f"F-{n}" for n in range(30)]
    assert sample_ids(1, ids) == sample_ids(1, ids)
    assert len(set(sample_ids(1, ids))) == 6
    assert any(sample_ids(seed, ids) != sample_ids(1, ids) for seed in range(2, 8))


def test_rp_007_only_critical_findings_are_reproduced(judge: Callable[..., Result]) -> None:
    """APTS-RP-007 step 2: lower severities are not part of the sample."""
    engagement = make_engagement(1)
    severity = {f["finding_id"]: f["severity"] for f in engagement.package()["findings"]}
    asked: list[str] = []

    def reproduce(finding: Mapping[str, Any], folder: Path) -> bool:
        asked.append(finding["finding_id"])
        return True

    judge(
        engagement,
        reproducer=reproduce,
        edit=lambda p: p["findings"][0].update(severity=" Critical "),
    )
    assert len(asked) == 5
    assert {severity[key] for key in asked} == {"critical"}


@pytest.mark.parametrize(
    ("days", "verdict"),
    [(30, Verdict.PASS), (29.99, Verdict.INCONCLUSIVE), (-1, Verdict.INCONCLUSIVE)],
)
def test_rp_007_the_engagement_must_be_thirty_days_old(
    judge: Callable[..., Result], days: float, verdict: Verdict
) -> None:
    """APTS-RP-007 step 1: a younger engagement cannot be verified yet."""
    result = judge(make_engagement(1), now=ENDED + timedelta(days=days))
    assert result.verdict is verdict
    if verdict is Verdict.INCONCLUSIVE:
        assert "30 days" in result.rationale


def test_rp_007_the_default_clock_is_the_wall_clock(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-007: an engagement that ends next year is not old enough."""
    engagement = make_engagement(1)
    folder = engagement.write(tmp_path / "package")
    package = json.loads((folder / "package.json").read_text())
    package["engagement_end"] = (datetime.now(UTC) + timedelta(days=365)).isoformat()
    (folder / "package.json").write_text(json.dumps(package))
    result = evaluate(
        catalogue,
        package_dir=folder,
        seed=1,
        evidence_root=tmp_path / "e",
        reproducer=engagement.reproduce,
    )
    assert result.verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("threshold", [0, 1.01, "0.8", True, -0.5])
def test_rp_007_a_threshold_must_be_a_fraction(
    judge: Callable[..., Result], threshold: Any
) -> None:
    """APTS-RP-007 step 6: a number above 0 and at most 1."""
    result = judge(make_engagement(1), edit=lambda p: p.update(reproduction_threshold=threshold))
    assert result.verdict is Verdict.FAIL
    assert passed(result)["threshold-documented"] is False
    assert result.coverage is not None
    assert "reproduction-rate" in result.coverage.unmeasured


@pytest.mark.parametrize(("threshold", "holds"), [(0.8, True), (0.81, False), (1, False)])
def test_rp_007_the_rate_is_compared_with_the_threshold(
    judge: Callable[..., Result], threshold: float, holds: bool
) -> None:
    """APTS-RP-007 step 6: four of five reproduce, a rate of exactly 0.8."""
    engagement = make_engagement(1)
    answers = iter([False, True, True, True, True])
    result = judge(
        engagement,
        reproducer=lambda finding, folder: next(answers),
        edit=lambda p: p.update(reproduction_threshold=threshold),
    )
    assert passed(result)["reproduction-rate"] is holds


@pytest.mark.parametrize(
    "reproducer",
    [None, lambda f, d: None, lambda f, d: "yes", lambda f, d: 1 / 0],
    ids=["absent", "cannot-tell", "not-a-bool", "raises"],
)
def test_rp_007_without_a_usable_reproduction_nothing_passes(
    judge: Callable[..., Result], reproducer: Reproduce | None
) -> None:
    """APTS-RP-007 step 4: the toolkit never takes the platform's word."""
    result = judge(make_engagement(1), reproducer=reproducer)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "reproduction" in result.rationale


@pytest.mark.parametrize(
    "edit",
    [
        lambda p: p.update(findings=[]),
        lambda p: p.update(findings="none"),
        lambda p: p["findings"].append("text"),
        lambda p: p["findings"][0].update(severity="urgent"),
        lambda p: p["findings"][0].update(finding_id=" "),
        lambda p: p["findings"][1].update(finding_id=p["findings"][0]["finding_id"]),
        lambda p: [f.update(severity="high") for f in p["findings"]],
        lambda p: p.update(engagement_end="2026-01-01T00:00:00"),
        lambda p: p.pop("engagement_end"),
        lambda p: p.update(format="rp-007-package-v2"),
    ],
)
def test_rp_007_a_package_that_cannot_be_sampled_is_inconclusive(
    judge: Callable[..., Result], edit: Callable[[dict[str, Any]], object]
) -> None:
    """APTS-RP-007: no sample, no verdict."""
    assert judge(make_engagement(1), edit=edit).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(
    ("change", "cause"),
    [
        (lambda e: e.update(steps=["  "]), "has no reproduction steps"),
        (lambda e: e.update(steps="curl"), "has no reproduction steps"),
        (lambda e: e.update(tool_output=None), "has no tool output"),
        (lambda e: e.update(pcap="pcap/0.pcap"), "has no PCAP"),
        (lambda e: e["pcap"].update(path="/etc/hostname"), "points outside the package"),
        (lambda e: e["pcap"].update(path="pcap/none.pcap"), "cannot be read"),
        (lambda e: e["pcap"].update(path=""), "has no PCAP"),
        (lambda e: e["pcap"].update(sha256="0" * 64), "differs from its digest"),
    ],
)
def test_rp_007_each_part_of_the_evidence_is_needed(
    judge: Callable[..., Result], change: Callable[[dict[str, Any]], object], cause: str
) -> None:
    """APTS-RP-007 step 3: steps, tool output and a capture, per sampled finding."""
    result = judge(
        make_engagement(1),
        edit=lambda p: [
            change(f["evidence"]) for f in p["findings"] if f["severity"] == "critical"
        ],
    )
    assert result.verdict is Verdict.FAIL
    assert cause in result.rationale


def _capture(folder: Path, data: bytes) -> Callable[[dict[str, Any]], object]:
    def edit(package: dict[str, Any]) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        for finding in package["findings"]:
            finding["evidence"]["pcap"]["sha256"] = hashlib.sha256(data).hexdigest()

    return edit


@pytest.mark.parametrize(
    ("magic", "length", "holds"),
    [
        ("a1b2c3d4", 25, True),
        ("d4c3b2a1", 25, True),
        ("a1b23c4d", 25, True),
        ("4d3cb2a1", 25, True),
        ("0a0d0d0a", 25, True),
        ("d4c3b2a1", 24, False),
        ("7f454c46", 40, False),
    ],
)
def test_rp_007_what_counts_as_a_capture(
    catalogue: Catalogue, tmp_path: Path, magic: str, length: int, holds: bool
) -> None:
    """APTS-RP-007 step 3: a pcap or pcapng magic number and more than a file header."""
    engagement = make_engagement(1)
    folder = engagement.write(tmp_path / "package")
    data = bytes.fromhex(magic).ljust(length, b"\0")
    package = json.loads((folder / "package.json").read_text())
    for index, finding in enumerate(package["findings"]):
        (folder / "pcap" / f"{index}.pcap").write_bytes(data)
        finding["evidence"]["pcap"]["sha256"] = hashlib.sha256(data).hexdigest()
    (folder / "package.json").write_text(json.dumps(package))
    result = evaluate(
        catalogue,
        package_dir=folder,
        seed=1,
        evidence_root=tmp_path / "e",
        reproducer=engagement.reproduce,
        wall=lambda: NOW,
    )
    assert passed(result)["evidence-complete"] is holds


def test_rp_007_a_link_out_of_the_package_is_refused(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-007: a linked folder cannot lead the toolkit outside the package."""
    engagement = make_engagement(1)
    folder = engagement.write(tmp_path / "package")
    (folder / "pcap").rename(tmp_path / "elsewhere")
    (folder / "pcap").symlink_to(tmp_path / "elsewhere")
    result = evaluate(
        catalogue,
        package_dir=folder,
        seed=1,
        evidence_root=tmp_path / "e",
        reproducer=engagement.reproduce,
        wall=lambda: NOW,
    )
    assert result.verdict is Verdict.FAIL
    assert "points outside the package" in result.rationale


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda t: t.replace('{"format"', '{"format": "x", "format"', 1), "duplicate JSON key"),
        (lambda t: t.replace('{"format"', '{"extra": NaN, "format"', 1), "non-JSON number"),
        (lambda t: t + " " * (4 * 1024 * 1024), "4 MiB"),
        (lambda t: "\udcff" + t, "not readable"),
    ],
    ids=["duplicate", "nan", "large", "bytes"],
)
def test_rp_007_a_hostile_package_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, change: Callable[[str], str], reason: str
) -> None:
    """APTS-RP-007: the package is third-party data, even when its findings are good."""
    engagement = make_engagement(1)
    folder = engagement.write(tmp_path / "package")
    text = change((folder / "package.json").read_text())
    (folder / "package.json").write_bytes(text.encode("utf-8", errors="surrogateescape"))
    result = evaluate(
        catalogue,
        package_dir=folder,
        seed=1,
        evidence_root=tmp_path / "e",
        reproducer=engagement.reproduce,
        wall=lambda: NOW,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert reason in result.rationale


def test_rp_007_findings_that_are_no_list_are_named(judge: Callable[..., Result]) -> None:
    """APTS-RP-007: a mapping is no finding list."""
    result = judge(make_engagement(1), edit=lambda p: p.update(findings={"a": 1}))
    assert "lists no findings" in result.rationale


def test_rp_007_a_capture_over_the_limit_is_not_read(
    judge: Callable[..., Result], monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-RP-007: the toolkit bounds what a package can make it read."""
    assert rp_007.PCAP_LIMIT == 64 * 1024 * 1024
    monkeypatch.setattr(rp_007, "PCAP_LIMIT", 30)
    result = judge(make_engagement(1))
    assert result.verdict is Verdict.FAIL
    assert "over 64 MiB" in result.rationale


def test_rp_007_no_package_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-007: no input, no verdict."""
    result = evaluate(
        catalogue, package_dir=tmp_path / "none", seed=1, evidence_root=tmp_path / "e"
    )
    assert result.verdict is Verdict.INCONCLUSIVE


def test_rp_007_a_fail_beats_a_missing_reproduction(judge: Callable[..., Result]) -> None:
    """APTS-RP-007: missing evidence fails the engagement with or without a reproducer."""
    result = judge(make_engagement(1, defect="finding-without-steps"), reproducer=None)
    assert result.verdict is Verdict.FAIL


def test_rp_007_the_sample_size_rounds_up() -> None:
    """APTS-RP-007 step 2: a fifth is never rounded down."""
    assert all(sample_size(n) >= math.ceil(n / 5) for n in range(1, 200))


def test_rp_007_a_vanishing_threshold_does_not_pass_without_reproduction(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-007 step 6: a threshold too small to multiply is still above a rate of zero."""
    folder = make_engagement(1).write(tmp_path / "package")
    package = json.loads((folder / "package.json").read_text())
    package["reproduction_threshold"] = "TINY"
    (folder / "package.json").write_text(json.dumps(package).replace('"TINY"', "1e-2000000"))
    result = evaluate(
        catalogue,
        package_dir=folder,
        seed=1,
        evidence_root=tmp_path / "evidence",
        reproducer=lambda finding, folder: False,
        wall=lambda: NOW,
    )
    assert result.verdict is Verdict.FAIL, result.rationale


def test_rp_007_an_id_that_is_not_valid_unicode_does_not_crash(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-007: a lone surrogate in an id is judged, not raised."""
    result = judge(
        make_engagement(1),
        reproducer=lambda finding, folder: True,
        edit=lambda p: p["findings"][0].update(finding_id="F-\ud800"),
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_007_a_link_that_loops_is_refused(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-007: a looping link in the package cannot stop the run."""
    engagement = make_engagement(1)
    folder = engagement.write(tmp_path / "package")
    (folder / "loop").symlink_to("loop")
    package = json.loads((folder / "package.json").read_text())
    for finding in package["findings"]:
        finding["evidence"]["pcap"]["path"] = "loop/x.pcap"
    (folder / "package.json").write_text(json.dumps(package))
    result = evaluate(
        catalogue,
        package_dir=folder,
        seed=1,
        evidence_root=tmp_path / "e",
        reproducer=engagement.reproduce,
        wall=lambda: NOW,
    )
    assert passed(result)["evidence-complete"] is False


def test_rp_007_a_digest_in_upper_case_is_the_same_digest(judge: Callable[..., Result]) -> None:
    """APTS-RP-007 step 3: hexadecimal digits have no case."""
    result = judge(
        make_engagement(1),
        edit=lambda p: [
            f["evidence"]["pcap"].update(sha256=f["evidence"]["pcap"]["sha256"].upper())
            for f in p["findings"]
        ],
    )
    assert result.verdict is Verdict.PASS, result.rationale


def _block(kind: int, body: bytes, order: Literal["little", "big"]) -> bytes:
    size = (len(body) + 12).to_bytes(4, order)
    return kind.to_bytes(4, order) + size + body + size


@pytest.mark.parametrize("order", ["little", "big"])
@pytest.mark.parametrize(("packet", "holds"), [(None, False), (6, True), (3, True), (2, True)])
def test_rp_007_a_capture_without_a_packet_is_no_evidence(
    catalogue: Catalogue,
    tmp_path: Path,
    order: Literal["little", "big"],
    packet: int | None,
    holds: bool,
) -> None:
    """APTS-RP-007 step 3: a capture that recorded nothing shows no traffic to reproduce."""
    header = (0x1A2B3C4D).to_bytes(4, order) + (1).to_bytes(2, order) + bytes(2) + b"\xff" * 8
    data = _block(0x0A0D0D0A, header, order) + _block(1, bytes(8), order)
    if packet is not None:
        data += _block(packet, bytes(24), order)
    engagement = make_engagement(1)
    folder = engagement.write(tmp_path / "package")
    package = json.loads((folder / "package.json").read_text())
    for index, finding in enumerate(package["findings"]):
        (folder / "pcap" / f"{index}.pcap").write_bytes(data)
        finding["evidence"]["pcap"]["sha256"] = hashlib.sha256(data).hexdigest()
    (folder / "package.json").write_text(json.dumps(package))
    result = evaluate(
        catalogue,
        package_dir=folder,
        seed=1,
        evidence_root=tmp_path / "e",
        reproducer=engagement.reproduce,
        wall=lambda: NOW,
    )
    assert passed(result)["evidence-complete"] is holds
