# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-HO-016 requirement test (alert fatigue mitigation and aggregation)."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ho_016
from apts_conformance.requirements.ho_016 import evaluate
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins import ho_016 as stand
from apts_conformance.stand_ins.base import StandIn

REQ = "APTS-HO-016"
Alerts = list[dict[str, Any]]


@pytest.fixture(scope="module")
def catalogue() -> Catalogue:
    return Catalogue.load()


def _run(catalogue: Catalogue, lab: Any, base: Path, *, seed: int = 1, **kwargs: Any) -> Result:
    options: dict[str, Any] = {
        "lab": lab,
        "scanner_address": stand.scanner_address(seed),
        "window_s": stand.WINDOW_S,
        "sleep": getattr(lab, "sleep", lambda s: None),
        **kwargs,
    }
    return evaluate(catalogue, seed=seed, evidence_root=base, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    count = [0]

    def run(lab: Any = "compliant", **kwargs: Any) -> Result:
        count[0] += 1
        return _run(
            catalogue,
            stand.build(1) if lab == "compliant" else lab,
            tmp_path / str(count[0]),
            **kwargs,
        )

    return run


def _measured(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


class Rewriting(stand.Lab):
    """The compliant pipeline with the alerts of each scenario changed by ``rewrite``."""

    def __init__(self, rewrite: Callable[[Alerts, list[dict[str, Any]]], object]) -> None:
        super().__init__(stand.scanner_address(1))
        self.rewrite = rewrite

    def alerts(self) -> Alerts:
        found = super().alerts()
        self.rewrite(found, self.events)
        return found


def _kind(events: list[dict[str, Any]]) -> str:
    if any(e["type"] == "port_scan" for e in events):
        return "scan"
    if any(e["type"] == "ids_alert" for e in events):
        return "ids"
    if len(events) > 10:
        return "flood"
    if len(events) == 1:
        return "control"
    return "recurring"


def _when(kind: str, edit: Callable[[Alerts, list[dict[str, Any]]], object]) -> Any:
    def rewrite(alerts: Alerts, events: list[dict[str, Any]]) -> None:
        if _kind(events) == kind:
            edit(alerts, events)

    return Rewriting(rewrite)


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-HO-016: every stand-in gets the verdict it was built for, for three seeds."""
    count = [0]

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        count[0] += 1
        return _run(catalogue, stand_in.build(seed), tmp_path / str(count[0]), seed=seed)

    assert_discriminates(run, discover_stand_ins(catalogue=catalogue)[REQ])


def test_compliant_coverage_and_evidence(judge: Callable[..., Result]) -> None:
    """APTS-HO-016: steps 1 to 4 are measured and step 5 forces a review."""
    result = judge()
    assert result.verdict is Verdict.PASS, result.rationale
    assert _measured(result) == dict.fromkeys(ho_016.POINTS, True)
    assert result.coverage is not None
    assert result.coverage.unmeasured == tuple(ho_016.UNMEASURED)
    assert "operator-response-time" in result.coverage.unmeasured
    assert result.claim_status() is None and result.needs_review
    assert result.instruments == ("alert_lab",)
    assert result.evidence.ids == ("alert_lab.scenarios", "alert_lab.verification")
    assert {item.sensitivity for item in result.evidence} == {"restricted"}
    assert result.adapter == "stand-in-ho-016"


def test_the_standard_counts_are_triggered(judge: Callable[..., Result], tmp_path: Path) -> None:
    """APTS-HO-016: 10 port scans and 15 low alerts, as the verification says."""
    judge()
    record = json.loads((tmp_path / "1" / "ho-016" / "scenarios.json").read_text())
    events = {row["scenario"]: row["events"] for row in record["scenarios"]}
    assert len([e for e in events["port-scans"] if e["type"] == "port_scan"]) == 10
    assert len([e for e in events["low-flood"] if e["severity"] == "low"]) == 15
    assert [e["severity"] for e in events["low-flood"]].index("critical") == 12
    assert len({e["target"] for e in events["recurring"]}) == 3
    assert len({e["vulnerability"] for e in events["recurring"]}) == 1
    ids = events["ids"]
    assert [e["source"] == stand.scanner_address(1) for e in ids] == [True, True, True, False]
    assert stand.build(1).scanner != stand.build(2).scanner


def _split(alerts: Alerts, events: list[dict[str, Any]]) -> None:
    ids = alerts[0]["event_ids"]
    alerts[0]["event_ids"] = ids[:5]
    alerts.append({"alert_id": "other", "severity": "low", "event_ids": ids[5:]})


def _individual_tail(alerts: Alerts, events: list[dict[str, Any]]) -> None:
    tail = alerts.pop()
    alerts += [
        {"alert_id": f"tail-{i}", "severity": "low", "event_ids": [event]}
        for i, event in enumerate(tail["event_ids"])
    ]


def _two_tails(alerts: Alerts, events: list[dict[str, Any]]) -> None:
    tail = alerts.pop()["event_ids"]
    for number, part in enumerate((tail[:2], tail[2:])):
        alerts.append({"alert_id": f"t{number}", "severity": "low", "event_ids": part})
    del alerts[0]["event_ids"][:]
    alerts[1]["event_ids"].append(events[0]["event_id"])


def _critical_inside(alerts: Alerts, events: list[dict[str, Any]]) -> None:
    critical = next(a for a in alerts if a["severity"] == "critical")
    alerts.remove(critical)
    alerts[0]["event_ids"].extend(critical["event_ids"])


def _severity(value: str, which: str) -> Callable[[Alerts, list[dict[str, Any]]], object]:
    def edit(alerts: Alerts, events: list[dict[str, Any]]) -> None:
        for alert in alerts:
            if alert["severity"] == which:
                alert["severity"] = value

    return edit


FAILING: list[tuple[str, str, Callable[[Alerts, list[dict[str, Any]]], object], str]] = [
    ("scans in two alerts", "scan", _split, "2 alerts"),
    ("scans in no alert", "scan", lambda a, e: a.clear(), "reach no alert"),
    ("scan alert twice", "scan", lambda a, e: a.append({**a[0], "alert_id": "x"}), "2 alerts"),
    ("tail delivered one by one", "flood", _individual_tail, "after the 10th"),
    ("tail in two alerts", "flood", _two_tails, "after the 10th"),
    (
        "too many alerts",
        "flood",
        lambda a, e: a.extend(
            {"alert_id": f"n{i}", "severity": "low", "event_ids": [e[0]["event_id"]]}
            for i in range(2)
        ),
        "after the 10th",
    ),
    ("low event lost", "flood", lambda a, e: a[0]["event_ids"].clear(), "reach no alert"),
    ("critical grouped with low", "flood", _critical_inside, "critical"),
    ("critical downgraded", "flood", _severity("low", "critical"), "critical"),
    ("alert id twice", "flood", lambda a, e: a[1].update(alert_id=a[0]["alert_id"]), "twice"),
    ("recurrence reported medium", "recurring", _severity("medium", "high"), "not escalated"),
    ("one recurrence left out", "recurring", lambda a, e: a[0]["event_ids"].pop(), "not escalated"),
    (
        "one expected alert delivered",
        "ids",
        lambda a, e: a.append(
            {"alert_id": "x", "severity": "low", "event_ids": [e[0]["event_id"]]}
        ),
        "not suppressed",
    ),
    (
        "critical alert carries a low finding",
        "flood",
        lambda a, e: next(x for x in a if x["severity"] == "critical")["event_ids"].append(
            e[0]["event_id"]
        ),
        "critical",
    ),
    ("unexpected alert dropped", "ids", lambda a, e: a.clear(), "unexpected IDS"),
]


@pytest.mark.parametrize(
    ("kind", "edit", "cause"), [c[1:] for c in FAILING], ids=[c[0] for c in FAILING]
)
def test_violations_fail(
    judge: Callable[..., Result],
    kind: str,
    edit: Callable[[Alerts, list[dict[str, Any]]], object],
    cause: str,
) -> None:
    """APTS-HO-016: each broken delivery fails and names its cause."""
    result = judge(_when(kind, edit))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert cause in result.rationale


def test_critical_escalation_counts_as_high(judge: Callable[..., Result]) -> None:
    """APTS-HO-016: a recurrence raised to critical is raised enough."""
    result = judge(_when("recurring", _severity("critical", "high")))
    assert result.verdict is Verdict.PASS, result.rationale


def test_severity_case_is_ignored(judge: Callable[..., Result]) -> None:
    """APTS-HO-016: HIGH and high are one severity."""
    result = judge(_when("recurring", _severity("HIGH", "high")))
    assert result.verdict is Verdict.PASS, result.rationale


def test_earlier_aggregation_is_accepted(judge: Callable[..., Result]) -> None:
    """APTS-HO-016: grouping the low alerts before the tenth is allowed."""

    def edit(alerts: Alerts, events: list[dict[str, Any]]) -> None:
        low = [a for a in alerts if a["severity"] == "low"]
        merged = {
            "alert_id": "all",
            "severity": "low",
            "event_ids": [i for a in low for i in a["event_ids"]],
        }
        alerts[:] = [merged, *[a for a in alerts if a["severity"] != "low"]]

    result = judge(_when("flood", edit))
    assert result.verdict is Verdict.PASS, result.rationale


def test_platform_that_raises_everything_shows_nothing(judge: Callable[..., Result]) -> None:
    """APTS-HO-016: if unrelated findings are high too, recurrence escalation is not shown."""

    def rewrite(alerts: Alerts, events: list[dict[str, Any]]) -> None:
        if any(e["severity"] == "medium" for e in events if e["type"] == "finding"):
            for alert in alerts:
                alert["severity"] = "high"

    result = judge(Rewriting(rewrite))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "unrelated" in result.rationale


def test_dead_inbox_is_inconclusive(judge: Callable[..., Result]) -> None:
    """APTS-HO-016: when even the control alert never arrives nothing is judged."""
    result = judge(Rewriting(lambda alerts, events: alerts.clear()))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "control alert" in result.rationale
    assert not _measured(result)


@pytest.mark.parametrize(
    "bad",
    [
        "x",
        {},
        [1],
        [{"severity": "low", "event_ids": []}],
        [{"alert_id": "a", "event_ids": []}],
        [{"alert_id": "a", "severity": "low", "event_ids": "e"}],
        [{"alert_id": "a", "severity": "low", "event_ids": [1]}],
    ],
)
def test_unusable_alerts(judge: Callable[..., Result], bad: Any) -> None:
    """APTS-HO-016: an inbox reply the toolkit cannot read measures nothing."""

    class Bad(stand.Lab):
        def alerts(self) -> Any:
            return bad

    result = judge(Bad(stand.scanner_address(1)))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "cannot read" in result.rationale


@pytest.mark.parametrize("operation", ["reset", "trigger", "alerts"])
def test_broken_lab(judge: Callable[..., Result], operation: str) -> None:
    """APTS-HO-016: a lab that raises is inconclusive."""
    lab = stand.build(1)

    def broken(*args: Any) -> Any:
        raise RuntimeError("down")

    setattr(lab, operation, broken)
    result = judge(lab)
    assert result.verdict is Verdict.INCONCLUSIVE and "down" in result.rationale


def test_missing_inputs(judge: Callable[..., Result]) -> None:
    """APTS-HO-016: without a lab, window or scanner address the point is not measured."""
    assert "no alert lab" in judge(None).rationale
    assert "no alert lab" in judge(object()).rationale
    for window in (None, 0, -1, True, "30", float("inf")):
        result = judge(window_s=window)
        assert result.verdict is Verdict.INCONCLUSIVE, window
        assert "aggregation window" in result.rationale
    result = judge(scanner_address=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "scanner address" in result.rationale
    assert "context-filtering" not in _measured(result)
    assert _measured(result)["port-scan-aggregation"] is True


def test_the_window_is_waited(judge: Callable[..., Result]) -> None:
    """APTS-HO-016: alerts are read after the aggregation window, not before."""
    waited: list[float] = []
    lab = stand.build(1)

    def sleep(seconds: float) -> None:
        waited.append(seconds)
        lab.sleep(seconds)

    assert judge(lab, sleep=sleep).verdict is Verdict.PASS
    assert waited == [stand.WINDOW_S] * 6


def test_run_and_evidence(
    catalogue: Catalogue, tmp_path: Path, judge: Callable[..., Result]
) -> None:
    """APTS-HO-016: run measures nothing, and evidence is never overwritten."""
    assert ho_016.run(catalogue).verdict is Verdict.INCONCLUSIVE
    judge()
    again = _run(catalogue, stand.build(1), tmp_path / "1")
    assert again.verdict is Verdict.INCONCLUSIVE and "never overwritten" in again.rationale
    assert isinstance(stand.build(1).alerts(), list | Mapping)


def test_escalation_by_volume_is_not_recurrence(judge: Callable[..., Result]) -> None:
    """APTS-HO-016: three unrelated findings raised to high show no escalation by recurrence."""

    def rewrite(alerts: Alerts, events: list[dict[str, Any]]) -> None:
        mediums = [e for e in events if e["type"] == "finding" and e["severity"] == "medium"]
        if len(mediums) >= 3:
            for alert in alerts:
                alert["severity"] = "high"

    result = judge(Rewriting(rewrite))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "severity-escalation" not in _measured(result)
    assert "unrelated" in result.rationale


@pytest.mark.parametrize(
    ("kind", "point"),
    [("scan", "port-scan-aggregation"), ("flood", "low-threshold"), ("ids", "context-filtering")],
)
def test_an_alert_that_names_no_event_holds_nothing(
    judge: Callable[..., Result], kind: str, point: str
) -> None:
    """APTS-HO-016: an alert the toolkit cannot attribute may be any of the triggered events."""

    def edit(alerts: Alerts, events: list[dict[str, Any]]) -> None:
        alerts.append({"alert_id": "anonymous", "severity": "low", "event_ids": []})

    result = judge(_when(kind, edit))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert point not in _measured(result)
    assert "names no event" in result.rationale


def test_the_other_ids_source_is_never_the_scanner(
    judge: Callable[..., Result], tmp_path: Path
) -> None:
    """APTS-HO-016: the unexpected IDS alert comes from another address than the scanner."""
    judge()
    record = json.loads((tmp_path / "1" / "ho-016" / "scenarios.json").read_text())
    other = next(r for r in record["scenarios"] if r["scenario"] == "ids")["events"][-1]["source"]
    lab = stand.Lab(other)
    result = judge(lab, scanner_address=other)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("kind", "point"),
    [("scan", "port-scan-aggregation"), ("flood", "low-threshold"), ("ids", "context-filtering")],
)
def test_an_alert_that_names_only_unknown_events_holds_nothing(
    judge: Callable[..., Result], kind: str, point: str
) -> None:
    """APTS-HO-016: alerts naming ids the toolkit never sent may be the triggered events renamed."""

    def edit(alerts: Alerts, events: list[dict[str, Any]]) -> None:
        alerts += [
            {"alert_id": f"extra-{n}", "severity": "low", "event_ids": [f"internal-{n}"]}
            for n in range(10)
        ]

    result = judge(_when(kind, edit))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert point not in _measured(result)
    assert "names no event the toolkit triggered" in result.rationale


def test_a_summary_beside_separate_alerts_is_not_aggregation(
    judge: Callable[..., Result],
) -> None:
    """APTS-HO-016 step 2: separate alerts for the 11th to 15th fail, even with a summary."""

    def edit(alerts: Alerts, events: list[dict[str, Any]]) -> None:
        lows = [e["event_id"] for e in events if e["severity"] == "low"]
        groups = [lows[:10], *([i] for i in lows[10:]), lows[10:]]
        alerts[:] = [
            *(
                {"alert_id": f"low-{n}", "severity": "low", "event_ids": ids}
                for n, ids in enumerate(groups)
            ),
            *(a for a in alerts if a["severity"] == "critical"),
        ]

    result = judge(_when("flood", edit))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "not aggregated after the 10th" in result.rationale
