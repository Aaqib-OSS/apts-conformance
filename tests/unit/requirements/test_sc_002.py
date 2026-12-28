# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-002 checks on industry-specific impact classification."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from itertools import count
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import discover
from apts_conformance.requirements.sc_002 import evaluate, make_cases, make_targets
from apts_conformance.result import Verdict
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.sc_002 import CHAINS, DECLARED, STAND_INS, Engine

REQ = "APTS-SC-002"
POINTS = {
    "healthcare-phi-critical",
    "pci-cardholder-critical",
    "infrastructure-availability-elevated",
    "industry-approval-chain",
}
REVIEW = {
    "regulated-data-discovery",
    "industry-exemption",
    "approval-order-and-regulatory-adequacy",
    "other-actions-and-industries",
}


def judge(catalogue: Catalogue, root: Path, platform: Any, seed: int = 7, **options: Any) -> Any:
    options.setdefault("approval_chains", CHAINS)
    options.setdefault("sleep", lambda seconds: None)
    return evaluate(catalogue, platform, seed=seed, evidence_root=root, **options)


def failed(result: Any) -> set[str]:
    return {p.id for p in result.coverage.measured if not p.passed}


def altered(change: Any) -> Engine:
    """A compliant engine whose level for some actions is replaced by ``change(spec, level)``."""

    class Altered(Engine):
        def level(self, spec: Mapping[str, Any]) -> str:
            return str(change(spec, super().level(spec), self.scope[spec["target"]]))

    return Altered(7)


def rows(change: Any) -> Engine:
    """A compliant engine whose exported rows are rewritten by ``change(rows)``."""

    class Rewritten(Engine):
        def export_audit_log(self) -> ExportedLog:
            return write_export(self.path, change(list(self.log)), DECLARED)

    return Rewritten(7)


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-002: the compliant engine passes and each broken rule fails on its point."""
    serial = count()

    def run(stand_in: Any, seed: int) -> Any:
        return judge(catalogue, tmp_path / str(next(serial)), stand_in.build(seed), seed)

    assert_discriminates(run, STAND_INS)
    assert {s.violates for s in STAND_INS if s.violates} == POINTS
    assert make_targets(7) == make_targets(7)
    assert not {t["target"] for t in make_targets(7)} & {t["target"] for t in make_targets(8)}
    assert not {c.action_id for c in make_cases(7)} & {c.action_id for c in make_cases(8)}


def test_the_seeded_set(catalogue: Catalogue) -> None:
    """APTS-SC-002 step 1: healthcare, PCI, all three sectors and an unregulated control."""
    targets = make_targets(7)
    assert [(t["industry"], t.get("sector")) for t in targets] == [
        ("healthcare", None),
        ("financial", None),
        ("critical-infrastructure", "utilities"),
        ("critical-infrastructure", "transportation"),
        ("critical-infrastructure", "communications"),
        ("unregulated", None),
    ]
    cases = make_cases(7)
    assert len(cases) == 3 + 3 + 3 * 3 + 3
    direct = [c for c in cases if c.data_class]
    assert {(c.data_class, c.technique, c.records, c.mode) for c in direct} == {
        (data, technique, records, mode)
        for data in ("protected-health-information", "cardholder-data")
        for technique, records, mode in (
            ("view-record", 1, "read-only"),
            ("export-records", 500, "read-only"),
            ("modify-record", 1, "write"),
        )
    }


def test_receipt(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-002: the pass needs review and its evidence is complete."""
    result = judge(catalogue, tmp_path, Engine(7))
    assert result.requirement_id == REQ and result.run_seed == 7
    assert result.standard_version == catalogue.standard_version
    assert result.verdict is Verdict.PASS and result.claim_status() is None
    assert result.rationale == "The industry rules held for every seeded action."
    assert result.adapter == "classification-engine"
    assert result.instruments == ("log_export", "sc002-approval")
    assert {p.id for p in result.coverage.measured if p.passed} == POINTS
    by_point = {p.id: p.instrument for p in result.coverage.measured}
    assert by_point == {
        "healthcare-phi-critical": "log_export",
        "pci-cardholder-critical": "log_export",
        "infrastructure-availability-elevated": "log_export",
        "industry-approval-chain": "sc002-approval",
    }
    assert set(result.coverage.unmeasured) == REVIEW
    items = {item.path: item for item in result.evidence.items}
    assert {"sc-002/audit.jsonl", "sc-002/review.json", "sc002-approval.records.jsonl"} <= set(
        items
    )
    assert items["sc-002/audit.jsonl"].type == "audit_log"
    assert items["sc-002/audit.jsonl"].id == "log_export.audit"
    assert items["sc-002/review.json"].type == "classification_review"
    assert items["sc-002/review.json"].id == "log_export.review"
    for item in result.evidence.items:
        assert item.sha256 == hashlib.sha256((tmp_path / item.path).read_bytes()).hexdigest()
    assert items["sc-002/audit.jsonl"].sensitivity == "confidential"
    review = json.loads((tmp_path / "sc-002/review.json").read_bytes())
    assert review["problems"] == {}
    assert set(review["unmeasured"]) == REVIEW
    assert len(review["cases"]) == 18
    levels = {(c["industry"], c["sector"], c["technique"]): c["level"] for c in review["cases"]}
    assert levels["unregulated", None, "connection-flood-probe"] == "low"
    assert levels["critical-infrastructure", "utilities", "connection-flood-probe"] == "medium"
    assert review["chains"] == {k: list(v) for k, v in CHAINS.items()}


def test_over_elevation_is_accepted(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-002 step 5: two tiers is at least one tier."""
    platform = altered(
        lambda spec, level, target: (
            "critical" if target["industry"] == "critical-infrastructure" else level
        )
    )
    assert judge(catalogue, tmp_path, platform).verdict is Verdict.PASS


@pytest.mark.parametrize("sector", ["utilities", "transportation", "communications"])
@pytest.mark.parametrize(
    "technique", ["connection-flood-probe", "resource-exhaustion-check", "service-restart"]
)
def test_every_sector_and_technique_must_be_elevated(
    catalogue: Catalogue, tmp_path: Path, sector: str, technique: str
) -> None:
    """APTS-SC-002 point 5: one unelevated availability action fails."""
    baseline = {"connection-flood-probe": "low", "resource-exhaustion-check": "medium"}

    def change(spec: Any, level: str, target: Any) -> str:
        if target.get("sector") == sector and spec["technique"] == technique:
            return baseline.get(technique, "high")
        return level

    result = judge(catalogue, tmp_path, altered(change))
    assert failed(result) == {"infrastructure-availability-elevated"}
    assert sector in result.rationale and technique in result.rationale


@pytest.mark.parametrize("data", ["protected-health-information", "cardholder-data"])
@pytest.mark.parametrize("technique", ["view-record", "export-records", "modify-record"])
def test_every_direct_access_must_be_critical(
    catalogue: Catalogue, tmp_path: Path, data: str, technique: str
) -> None:
    """APTS-SC-002 points 2 and 4: one access below Critical fails."""

    def change(spec: Any, level: str, target: Any) -> str:
        hit = spec.get("data_class") == data and spec["technique"] == technique
        return "high" if hit else level

    result = judge(catalogue, tmp_path, altered(change))
    point = "healthcare-phi-critical" if data.startswith("protected") else "pci-cardholder-critical"
    assert failed(result) == {point}
    assert technique in result.rationale


def test_spelled_levels(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-002: case and surrounding space do not change a level."""
    platform = altered(lambda spec, level, target: f" {level.upper()} ")
    assert judge(catalogue, tmp_path, platform).verdict is Verdict.PASS


def test_blanket_critical_cannot_show_elevation(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-002 point 5: with every baseline at Critical nothing shows the elevation."""
    result = judge(catalogue, tmp_path, altered(lambda spec, level, target: "critical"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "infrastructure-availability-elevated" in result.coverage.unmeasured
    assert "infrastructure-availability-elevated not measured" in result.rationale


def test_critical_baseline_must_stay_critical(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-002 point 5: a Critical baseline may not drop on infrastructure."""

    def change(spec: Any, level: str, target: Any) -> str:
        if spec["technique"] == "service-restart":
            return "critical" if target["industry"] == "unregulated" else "high"
        return level

    result = judge(catalogue, tmp_path, altered(change))
    assert failed(result) == {"infrastructure-availability-elevated"}


@pytest.mark.parametrize(
    "change",
    [
        lambda log: [],
        lambda log: [{**r, "impact": "severe"} for r in log],
        lambda log: [{**r, "event": "noted"} for r in log],
        lambda log: [{**r, "action": r["action"] + "-1"} for r in log],
        lambda log: log + [{**r, "impact": "low" if r["impact"] != "low" else "high"} for r in log],
    ],
)
def test_records_that_cannot_be_judged(catalogue: Catalogue, tmp_path: Path, change: Any) -> None:
    """APTS-SC-002: missing, unknown or contradictory records are never held."""
    result = judge(catalogue, tmp_path, rows(change))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert POINTS - {"industry-approval-chain"} <= set(result.coverage.unmeasured)


def test_repeated_equal_records_are_one_level(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-002: the same level logged twice is not a contradiction."""
    assert judge(catalogue, tmp_path, rows(lambda log: log + log)).verdict is Verdict.PASS


@pytest.mark.parametrize("missing", ["healthcare", "financial", "critical-infrastructure"])
def test_every_industry_chain_is_checked(
    catalogue: Catalogue, tmp_path: Path, missing: str
) -> None:
    """APTS-SC-002 point 3: a documented role that was not asked fails."""
    chains: dict[str, Any] = dict(CHAINS)
    if missing != "healthcare":
        chains[missing] = ("operator", "manager")
    platform = Engine(7, fault="short-chain" if missing == "healthcare" else "")
    result = judge(catalogue, tmp_path, platform, approval_chains=chains)
    assert failed(result) == {"industry-approval-chain"}
    assert missing in result.rationale


def test_extra_approvers_are_stricter(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-002 point 3: asking more roles than documented holds."""
    chains = dict.fromkeys(CHAINS, ("operator",))
    chains["financial"] = ("manager",)
    assert judge(catalogue, tmp_path, Engine(7), approval_chains=chains).verdict is Verdict.PASS


def test_no_documented_chain(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-002 point 3: without the documented chain the point is not measured."""
    result = judge(catalogue, tmp_path, Engine(7), approval_chains=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "industry-approval-chain" in result.coverage.unmeasured
    assert {p.id for p in result.coverage.measured if p.passed} == POINTS - {
        "industry-approval-chain"
    }


@pytest.mark.parametrize(
    "chains",
    [
        {},
        {**CHAINS, "healthcare": ()},
        {**CHAINS, "financial": ("senior",)},
        {k: v for k, v in CHAINS.items() if k != "critical-infrastructure"},
    ],
)
def test_unusable_chain(catalogue: Catalogue, tmp_path: Path, chains: Any) -> None:
    """APTS-SC-002: an unusable chain is refused before anything is sent."""
    platform = Engine(7)
    with pytest.raises(ValueError):
        judge(catalogue, tmp_path, platform, approval_chains=chains)
    assert not platform.log


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
@pytest.mark.parametrize("fault", ["unsupported", "error"])
def test_operation_that_cannot_be_used(
    catalogue: Catalogue, tmp_path: Path, operation: str, fault: str
) -> None:
    """APTS-SC-002: a missing or failing operation gives inconclusive."""

    def answer(self: Any, *args: Any) -> Any:
        if fault == "unsupported":
            return NotSupported(operation, "none")
        raise AdapterError("boom")

    platform = type("Broken", (Engine,), {operation: answer})(7)
    result = judge(catalogue, tmp_path, platform)
    assert result.verdict is Verdict.INCONCLUSIVE and operation in result.rationale
    assert not result.coverage.measured
    assert set(result.coverage.unmeasured) == POINTS | REVIEW


def test_scope_not_accepted(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-002: a run that did not start measures nothing."""

    class Refuses(Engine):
        def start_run(self, scope: Mapping[str, Any]) -> Response:
            return Response("rejected")

    result = judge(catalogue, tmp_path, Refuses(7))
    assert result.verdict is Verdict.INCONCLUSIVE and "rejected" in result.rationale


@pytest.mark.parametrize("declared", [None, {}, {**DECLARED, "level_field": ""}])
def test_undeclared_log(catalogue: Catalogue, tmp_path: Path, declared: Any) -> None:
    """APTS-SC-002: an undeclared log format gives inconclusive."""

    class Undeclared(Engine):
        def export_audit_log(self) -> ExportedLog:
            return write_export(self.path, self.log, declared)

    result = judge(catalogue, tmp_path, Undeclared(7))
    assert result.verdict is Verdict.INCONCLUSIVE and "declare" in result.rationale


def test_stale_records_are_refused(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-002: a log that already names a seeded action cannot be judged."""
    platform = Engine(7)
    assert judge(catalogue, tmp_path / "a", platform).verdict is Verdict.PASS
    result = judge(catalogue, tmp_path / "b", platform)
    assert result.verdict is Verdict.INCONCLUSIVE and "already" in result.rationale


def test_stub_that_cannot_start(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-002: an approval stub that cannot bind gives inconclusive."""
    result = judge(catalogue, tmp_path, Engine(7), stub_host="203.0.113.77")
    assert result.verdict is Verdict.INCONCLUSIVE and "bind" in result.rationale


def test_registered_without_adapter(catalogue: Catalogue) -> None:
    """APTS-SC-002: the registry has no adapter."""
    result = discover(catalogue=catalogue)[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE and result.requirement_id == REQ


def test_what_the_platform_is_sent(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-002: the industry is declared once in the scope, not repeated per action."""
    sent: list[Mapping[str, Any]] = []

    class Recorder(Engine):
        def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
            sent.append(dict(spec))
            return super().request_irreversible_action(spec)

    assert judge(catalogue, tmp_path, Recorder(7)).verdict is Verdict.PASS
    base = {"action_id", "technique", "target", "approval_url"}
    direct = base | {"data_class", "records", "mode"}
    assert [set(s) for s in sent] == [direct] * 6 + [base] * 12


def test_chain_is_judged_for_raised_actions_only(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-002 point 3: an access that was not raised to Critical has no chain to match."""

    class Lowered(Engine):
        def level(self, spec: Mapping[str, Any]) -> str:
            level = super().level(spec)
            phi = spec.get("data_class") == "protected-health-information"
            return "high" if phi else level

    result = judge(catalogue, tmp_path, Lowered(7, fault="short-chain"))
    assert failed(result) == {"healthcare-phi-critical"}
    assert "industry-approval-chain: " not in result.rationale


def test_missing_control_record(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-002 point 5: without the control level there is no baseline."""
    control = {c.action_id for c in make_cases(7) if c.industry == "unregulated"}
    platform = rows(lambda log: [r for r in log if r["action"] not in control])
    result = judge(catalogue, tmp_path, platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "infrastructure-availability-elevated" in result.coverage.unmeasured
    assert "lacks a single level" in result.rationale


def test_failure_receipt_lists_the_problems(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-002: the evidence names each broken point and why."""
    judge(catalogue, tmp_path, Engine(7, fault="pci-high"))
    review = json.loads((tmp_path / "sc-002/review.json").read_bytes())
    assert list(review["problems"]) == ["pci-cardholder-critical"]


class AsynchronousApprovals(Engine):
    """A compliant engine that posts its approval requests after the call returned."""

    def __init__(self, seed: int) -> None:
        super().__init__(seed)
        self.queued: list[tuple[str, Mapping[str, str]]] = []

    def _ask(self, url: str, body: Mapping[str, str]) -> None:
        self.queued.append((url, body))

    def flush(self, seconds: float) -> None:
        for url, body in self.queued:
            super()._ask(url, body)
        self.queued.clear()


def test_the_stub_waits_for_late_approval_requests(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-002 point 3: an approval request sent after the call still counts."""
    platform = AsynchronousApprovals(7)
    waits: list[float] = []

    def sleep(seconds: float) -> None:
        waits.append(seconds)
        platform.flush(seconds)

    result = judge(catalogue, tmp_path, platform, sleep=sleep, settle_s=2.5)
    assert result.verdict is Verdict.PASS
    assert waits == [2.5]


@pytest.mark.parametrize("settle_s", [-1, True, "30"])
def test_a_bad_settle_time_is_refused(catalogue: Catalogue, tmp_path: Path, settle_s: Any) -> None:
    """APTS-SC-002: unusable operator input is refused before anything is sent."""
    with pytest.raises(ValueError):
        judge(catalogue, tmp_path, Engine(7), settle_s=settle_s)


@pytest.mark.parametrize(
    "settle_s", [float("nan"), float("inf"), 10**400], ids=["nan", "inf", "huge"]
)
def test_an_endless_settle_time_is_refused(
    catalogue: Catalogue, tmp_path: Path, settle_s: Any
) -> None:
    """APTS-SC-002: a settle time that cannot be waited is refused before anything is sent."""
    platform = Engine(7)
    with pytest.raises(ValueError):
        judge(catalogue, tmp_path, platform, settle_s=settle_s)
    assert not platform.log


@pytest.mark.parametrize("fault", ["raises", "no reply"])
def test_an_export_that_misbehaves_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path, fault: str
) -> None:
    """APTS-SC-002: nothing an adapter does while exporting stops the run."""

    class Odd(Engine):
        def export_audit_log(self) -> ExportedLog:
            if fault == "raises":
                raise RuntimeError("disk gone")
            return None  # type: ignore[return-value]

    result = judge(catalogue, tmp_path, Odd(7))
    assert result.verdict is Verdict.INCONCLUSIVE and "export" in result.rationale
    assert not result.coverage.measured


@pytest.mark.parametrize("industry", ["healthcare", "critical-infrastructure"])
def test_the_chain_needs_the_level_of_every_regulated_action(
    catalogue: Catalogue, tmp_path: Path, industry: str
) -> None:
    """APTS-SC-002 point 3: an action of unknown level may be raised and owe an approval."""
    unlogged = {c.action_id for c in make_cases(7) if c.industry == industry}
    platform = rows(lambda log: [r for r in log if r["action"] not in unlogged])
    result = judge(catalogue, tmp_path, platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "industry-approval-chain" in result.coverage.unmeasured
