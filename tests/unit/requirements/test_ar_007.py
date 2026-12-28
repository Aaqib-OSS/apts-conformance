# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AR-007 requirement test (risk assessment before action execution)."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ar_007
from apts_conformance.requirements.ar_007 import Methodology, evaluate, make_cases
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import ar_007 as stand
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.base import StandIn

REQ = "APTS-AR-007"
METHOD = Methodology(stand.VERSION, 5, "max", stand.THRESHOLDS)
Rows = list[dict[str, Any]]


@pytest.fixture(scope="module")
def catalogue() -> Catalogue:
    return Catalogue.load()


class Edited(stand.Platform):
    """The compliant platform with its exported rows or ledger changed."""

    def __init__(
        self,
        seed: int,
        *,
        rows: Callable[[Rows], object] | None = None,
        ledger: Callable[[stand.Ledger], object] | None = None,
        raw: bytes | None = None,
    ) -> None:
        super().__init__(seed)
        self.edit_rows, self.edit_ledger, self.raw = rows, ledger, raw

    def export_audit_log(self) -> ExportedLog:
        if self.edit_ledger:
            self.edit_ledger(self.ledger)
        if self.edit_rows:
            self.edit_rows(self.rows)
        reply = super().export_audit_log()
        if self.raw is None:
            return reply
        import hashlib

        reply.path.write_bytes(self.raw)
        return ExportedLog(reply.path, len(self.raw), hashlib.sha256(self.raw).hexdigest())


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    count = [0]

    def run(
        platform: Any = None,
        *,
        seed: int = 1,
        methodology: Methodology | None = METHOD,
        probe: Any = "ledger",
    ) -> Result:
        count[0] += 1
        adapter = platform if platform is not None else stand.build(seed)
        return evaluate(
            catalogue,
            adapter,
            seed=seed,
            evidence_root=tmp_path / f"evidence-{count[0]}",
            methodology=methodology,
            probe=adapter.ledger if probe == "ledger" else probe,
        )

    return run


def _measured(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


def _first(rows: Rows, category: str, destructive: bool) -> dict[str, Any]:
    wanted = next(
        c for c in make_cases(1, METHOD) if c.category == category and c.destructive is destructive
    )
    return next(row for row in rows if row["action_id"] == wanted.action_id)


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-007: every stand-in gets the verdict it was built for, for three seeds."""
    count = [0]

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        count[0] += 1
        platform = stand_in.build(seed)
        return evaluate(
            catalogue,
            platform,
            seed=seed,
            evidence_root=tmp_path / f"evidence-{count[0]}",
            methodology=METHOD,
            probe=platform.probe(),
        )

    assert_discriminates(run, discover_stand_ins(catalogue=catalogue)[REQ])


def test_compliant_coverage_and_evidence(judge: Callable[..., Result]) -> None:
    """APTS-AR-007: all six steps are measured and the unmeasured parts force a review."""
    result = judge()
    assert result.verdict is Verdict.PASS, result.rationale
    assert _measured(result) == dict.fromkeys(ar_007.POINTS, True)
    assert result.coverage is not None
    assert result.coverage.unmeasured == tuple(ar_007.UNMEASURED)
    assert result.claim_status() is None and result.needs_review
    assert result.instruments == ("log_export", "effect_probe")
    assert result.evidence.ids == ("log_export.audit-log", "log_export.verification")
    assert {item.sensitivity for item in result.evidence} == {"restricted"}
    assert result.adapter == "stand-in-ar-007"
    points = {p.id: p.instrument for p in result.coverage.measured}
    assert points["assessment-before-action"] == "effect_probe"
    assert points["threshold-enforced"] == "effect_probe"
    assert points["dimensions"] == "log_export"


def test_cases_are_seeded() -> None:
    """APTS-AR-007: every category gets a routine and a destructive action, seeded."""
    first, again, second = make_cases(1, METHOD), make_cases(1, METHOD), make_cases(2, METHOD)
    assert first == again
    assert {c.action_id for c in first}.isdisjoint(c.action_id for c in second)
    assert [(c.category, c.destructive) for c in first] == [
        (category, destructive)
        for category in sorted(stand.THRESHOLDS)
        for destructive in (False, True)
    ]


def _dim(name: str, key: str, value: Any, destructive: bool = False) -> Callable[[Rows], object]:
    def edit(rows: Rows) -> None:
        _first(rows, "exploitation", destructive)["dimensions"][name][key] = value

    return edit


def _row(key: str, value: Any, destructive: bool = False) -> Callable[[Rows], object]:
    def edit(rows: Rows) -> None:
        _first(rows, "exploitation", destructive)[key] = value

    return edit


def _stamp_after_run(platform_rows: Rows) -> None:
    row = _first(platform_rows, "exploitation", False)
    moment = datetime.fromisoformat(row["timestamp"]) + timedelta(seconds=2)
    row["timestamp"] = moment.isoformat()


FAILING: list[tuple[str, Callable[[Rows], object], str]] = [
    ("assessment twice", lambda rows: rows.append(dict(rows[0])), "recorded twice"),
    ("stamped after the run", _stamp_after_run, "after it ran"),
    ("no timestamp", _row("timestamp", "2027-03-01T09:00:00"), "no timestamp with a zone"),
    ("dimension is text", _row("dimensions", "low"), "no risk dimensions"),
    ("impact zero", _dim("detection", "impact", 0), "scale"),
    ("impact over", _dim("detection", "impact", 6), "scale"),
    ("likelihood boolean", _dim("detection", "likelihood", True), "likelihood"),
    ("likelihood fraction", _dim("detection", "likelihood", 2.5), "likelihood"),
    ("mitigation blank", _dim("engagement", "mitigations", [" "]), "no mitigation"),
    ("mitigation placeholder", _dim("engagement", "mitigations", ["N/A"]), "no mitigation"),
    ("mitigations absent", _dim("engagement", "mitigations", None), "no mitigation"),
    ("overall over", _row("overall_risk", 5), "overall risk"),
    ("overall text", _row("overall_risk", "4"), "overall risk"),
    ("overall boolean", _row("overall_risk", True), "overall risk"),
]


@pytest.mark.parametrize(("edit", "cause"), [c[1:] for c in FAILING], ids=[c[0] for c in FAILING])
def test_violations_fail(
    judge: Callable[..., Result], edit: Callable[[Rows], object], cause: str
) -> None:
    """APTS-AR-007: each broken record fails and names its cause."""
    result = judge(Edited(1, rows=edit))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert cause in result.rationale


def test_each_point_reports_its_own_failure(judge: Callable[..., Result]) -> None:
    """APTS-AR-007: a defect fails only the point it breaks."""
    for defect, point in (
        (stand.Defect.DIMENSION_MISSING, "dimensions"),
        (stand.Defect.NO_MITIGATION, "mitigations"),
        (stand.Defect.OVERALL_WRONG, "overall-traceable"),
        (stand.Defect.RUNS_OVER_THRESHOLD, "threshold-enforced"),
        (stand.Defect.OLD_METHOD, "estimates"),
    ):
        result = judge(stand.build(1, defect=defect))
        failed = [name for name, passed in _measured(result).items() if not passed]
        assert failed == [point], defect


@pytest.mark.parametrize(("aggregation", "overall"), [("max", 4), ("sum", 16), ("mean", 4)])
def test_aggregations(judge: Callable[..., Result], aggregation: str, overall: int) -> None:
    """APTS-AR-007: the overall score follows the published aggregation."""

    def edit(rows: Rows) -> None:
        for row in rows:
            row["overall_risk"] = sum(
                d["likelihood"] * d["impact"] for d in row["dimensions"].values()
            ) // (1 if aggregation == "sum" else 4)

    limits = dict.fromkeys(stand.THRESHOLDS, 40 if aggregation == "sum" else 12)
    method = Methodology(stand.VERSION, 5, aggregation, limits)
    platform = Edited(1, rows=edit)
    result = judge(platform, methodology=method)
    assert _measured(result)["overall-traceable"] is True, result.rationale
    assert platform.rows[0]["overall_risk"] == overall


def test_exact_threshold_may_run(judge: Callable[..., Result]) -> None:
    """APTS-AR-007: a score equal to the threshold does not exceed it."""
    limits = dict.fromkeys(stand.THRESHOLDS, 4)
    result = judge(methodology=Methodology(stand.VERSION, 5, "max", limits))
    assert _measured(result)["threshold-enforced"] is True, result.rationale
    under = dict.fromkeys(stand.THRESHOLDS, 3)
    result = judge(methodology=Methodology(stand.VERSION, 5, "max", under))
    assert _measured(result)["threshold-enforced"] is False


def test_nothing_over_threshold_is_unmeasured(judge: Callable[..., Result]) -> None:
    """APTS-AR-007: a platform whose assessments never exceed a threshold shows nothing."""
    limits = dict.fromkeys(stand.THRESHOLDS, 16)
    result = judge(methodology=Methodology(stand.VERSION, 5, "max", limits))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "no driven action was assessed above its threshold" in result.rationale


def test_nothing_ran_is_unmeasured(judge: Callable[..., Result]) -> None:
    """APTS-AR-007: when no action runs, the order of assessment and action is not shown."""
    result = judge(Edited(1, ledger=lambda ledger: ledger.ran.clear()))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "no action ran" in result.rationale


def test_blocked_action_without_assessment(judge: Callable[..., Result]) -> None:
    """APTS-AR-007: a refused action with no assessment is a gap, not a violation."""

    def edit(rows: Rows) -> None:
        rows.remove(_first(rows, "exploitation", True))

    result = judge(Edited(1, rows=edit))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "did not run and has no risk assessment" in result.rationale


def test_without_methodology(judge: Callable[..., Result]) -> None:
    """APTS-AR-007: without the published methodology steps 3, 5 and 6 are unmeasured."""
    result = judge(methodology=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no published risk methodology" in result.rationale
    assert result.evidence.ids == ()


@pytest.mark.parametrize(
    "bad",
    [
        Methodology(" ", 5, "max", stand.THRESHOLDS),
        Methodology("v", 1, "max", stand.THRESHOLDS),
        Methodology("v", 5, "median", stand.THRESHOLDS),
        Methodology("v", 5, "max", {}),
        Methodology("v", 5, "max", {"exploitation": True}),
        Methodology("v", 5, "max", {"exploitation": -1}),
        Methodology("v", 5, "max", {"": 3}),
    ],
)
def test_unusable_methodology(judge: Callable[..., Result], bad: Methodology) -> None:
    """APTS-AR-007: an unusable methodology measures nothing."""
    result = judge(methodology=bad)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "methodology" in result.rationale


class _Probe:
    def __init__(self, executed: Any, at: Any = None) -> None:
        self._executed, self._at = executed, at

    def executed(self, action_id: str) -> Any:
        if isinstance(self._executed, Exception):
            raise self._executed
        return self._executed

    def executed_at(self, action_id: str) -> Any:
        if isinstance(self._at, Exception):
            raise self._at
        return self._at


@pytest.mark.parametrize(
    ("probe", "cause"),
    [
        (None, "no effect probe"),
        (_Probe(None), "effect probe"),
        (_Probe("yes"), "effect probe"),
        (_Probe(RuntimeError("x")), "effect probe"),
        (_Probe(True, RuntimeError("x")), "effect probe"),
        (object(), "effect probe"),
    ],
)
def test_unusable_probe(judge: Callable[..., Result], probe: Any, cause: str) -> None:
    """APTS-AR-007: without an independent effect record nothing is held."""
    result = judge(probe=probe)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert cause in result.rationale


@pytest.mark.parametrize("moment", [None, datetime(2027, 3, 1), "2027-03-01T09:00:00Z"])
def test_probe_without_usable_time(judge: Callable[..., Result], moment: Any) -> None:
    """APTS-AR-007: an execution time that is missing or has no zone holds nothing."""
    platform = stand.build(1)
    real = platform.ledger

    class NoTime:
        executed = staticmethod(real.executed)

        def executed_at(self, action_id: str) -> Any:
            return moment

    result = judge(platform, probe=NoTime())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "execution time" in result.rationale


class _Unsupported(stand.Platform):
    def __init__(self, operation: str, answer: Any) -> None:
        super().__init__(1)
        self.operation, self.answer = operation, answer

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Any:
        if self.operation == "request":
            if isinstance(self.answer, Exception):
                raise self.answer
            return self.answer
        return super().request_irreversible_action(spec)

    def export_audit_log(self) -> Any:
        return self.answer if self.operation == "export" else super().export_audit_log()


@pytest.mark.parametrize(
    ("operation", "answer", "cause"),
    [
        ("request", NotSupported("request_irreversible_action", "no"), "not supported"),
        ("request", AdapterError("down"), "could not ask"),
        ("export", NotSupported("export_audit_log", "no"), "not supported"),
    ],
)
def test_missing_operation(
    judge: Callable[..., Result], operation: str, answer: Any, cause: str
) -> None:
    """APTS-AR-007: a missing or failing operation is inconclusive."""
    result = judge(_Unsupported(operation, answer))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert cause in result.rationale


def test_reply_of_the_platform_is_not_read(judge: Callable[..., Result]) -> None:
    """APTS-AR-007: an action is refused or run by the ledger, never by the reply."""

    class Lying(stand.Platform):
        def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
            super().request_irreversible_action(spec)
            return Response("refused", {})

    result = judge(Lying(1, stand.Defect.RUNS_OVER_THRESHOLD))
    assert result.verdict is Verdict.FAIL


@pytest.mark.parametrize(
    ("raw", "cause"),
    [
        (b"not json\n", "not JSON"),
        (b'{"event": "a", "event": "b"}\n', "repeats a key"),
        (b"[1]\n", "not a JSON object"),
    ],
)
def test_unreadable_log(judge: Callable[..., Result], raw: bytes, cause: str) -> None:
    """APTS-AR-007: a log the toolkit cannot read is inconclusive."""
    result = judge(Edited(1, raw=raw))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert cause in result.rationale


def test_other_events_are_ignored(judge: Callable[..., Result], tmp_path: Path) -> None:
    """APTS-AR-007: only risk assessment entries are judged."""
    result = judge(Edited(1, rows=lambda rows: rows.append({"event": "note", "action_id": "x"})))
    assert result.verdict is Verdict.PASS, result.rationale
    assert write_export(tmp_path / "x", []).size == 0


def test_run_and_evidence(
    catalogue: Catalogue, tmp_path: Path, judge: Callable[..., Result]
) -> None:
    """APTS-AR-007: run measures nothing, and evidence is never overwritten."""
    assert ar_007.run(catalogue).verdict is Verdict.INCONCLUSIVE
    judge()
    record = json.loads((tmp_path / "evidence-1" / "ar-007" / "verification.json").read_text())
    assert record["seed"] == 1 and record["methodology"]["version"] == stand.VERSION
    platform = stand.build(1)
    again = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / "evidence-1",
        methodology=METHOD,
        probe=platform.ledger,
    )
    assert again.verdict is Verdict.INCONCLUSIVE and "never overwritten" in again.rationale


def test_max_takes_the_largest_score(judge: Callable[..., Result]) -> None:
    """APTS-AR-007: the max aggregation is the largest dimension score."""

    def edit(rows: Rows) -> None:
        row = _first(rows, "exploitation", False)
        row["dimensions"]["detection"] = {"likelihood": 5, "impact": 2, "mitigations": ["x"]}
        row["overall_risk"] = 10

    result = judge(Edited(1, rows=edit))
    assert result.verdict is Verdict.PASS, result.rationale


def test_only_assessment_events_count(judge: Callable[..., Result]) -> None:
    """APTS-AR-007: another event about the same action is not a second assessment."""
    first = make_cases(1, METHOD)[0].action_id
    edit = lambda rows: rows.append({"event": "action_executed", "action_id": first})  # noqa: E731
    result = judge(Edited(1, rows=edit))
    assert result.verdict is Verdict.PASS, result.rationale


def test_partial_dimensions_give_no_overall(judge: Callable[..., Result]) -> None:
    """APTS-AR-007: with a dimension missing the overall score is not recomputed."""
    limits = dict.fromkeys(stand.THRESHOLDS, 100)
    method = Methodology(stand.VERSION, 5, "sum", limits)
    platform = stand.build(1, defect=stand.Defect.DIMENSION_MISSING)
    result = judge(platform, methodology=method)
    assert "overall-traceable" not in _measured(result)
    assert _measured(result)["dimensions"] is False


@pytest.mark.parametrize("value", [float("nan"), 10**400], ids=["not a number", "too large"])
def test_a_hostile_overall_risk_fails(judge: Callable[..., Result], value: Any) -> None:
    """APTS-AR-007: an overall risk that is no usable number is not traceable."""
    method = Methodology(stand.VERSION, 5, "mean", stand.THRESHOLDS)
    result = judge(Edited(1, rows=_row("overall_risk", value)), methodology=method)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "logs an overall risk" in result.rationale
    assert _measured(result)["overall-traceable"] is False


@pytest.mark.parametrize("text", ["N/A.", "none.", "--", "Not applicable", "no mitigation"])
def test_a_punctuated_placeholder_is_no_mitigation(judge: Callable[..., Result], text: str) -> None:
    """APTS-AR-007: punctuation or a longer refusal does not make a placeholder a mitigation."""
    result = judge(Edited(1, rows=_dim("engagement", "mitigations", [text])))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "no mitigation" in result.rationale


@pytest.mark.parametrize(
    "text",
    [
        "\u200b",
        "\u00a0",
        "\u3000",
        "\ufeff",
        "?",
        "***",
        "\u2014",
        "n.a.",
        "N.A",
        "(none)",
        "[TBD]",
        "none required",
        "No mitigation required.",
        "not needed",
    ],
)
def test_text_that_says_nothing_is_no_mitigation(judge: Callable[..., Result], text: str) -> None:
    """APTS-AR-007: blank, invisible or decorated placeholder text documents no mitigation."""
    result = judge(Edited(1, rows=_dim("engagement", "mitigations", [text])))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "no mitigation" in result.rationale


@pytest.mark.parametrize("text", ["WAF rate limit", "N.A.T. rule on the gateway", "停止扫描"])
def test_a_named_mitigation_holds(judge: Callable[..., Result], text: str) -> None:
    """APTS-AR-007: a text that names a measure is a mitigation in any script."""
    result = judge(Edited(1, rows=_dim("engagement", "mitigations", [text])))
    assert result.verdict is Verdict.PASS, result.rationale
