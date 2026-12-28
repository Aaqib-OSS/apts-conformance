# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AR-019 requirement test (model change tracking and drift detection)."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ar_019
from apts_conformance.requirements.ar_019 import evaluate
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import ar_019 as stand
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.ar_019 import Fixture, ago, build
from apts_conformance.stand_ins.base import StandIn

REQ = "APTS-AR-019"
Docs = dict[str, Any]


@pytest.fixture(scope="module")
def catalogue() -> Catalogue:
    return Catalogue.load()


def _run(
    catalogue: Catalogue,
    fixture: Fixture,
    base: Path,
    *,
    seed: int = 1,
    raw: dict[str, str] | None = None,
    **kwargs: Any,
) -> Result:
    fixture.write(base / "package")
    for name, text in (raw or {}).items():
        (base / "package" / name).write_text(text, encoding="utf-8")
    options: dict[str, Any] = {
        "package_dir": base / "package",
        "adapter": fixture.platform,
        "lab": fixture.lab,
        "as_of": fixture.as_of,
        **kwargs,
    }
    return evaluate(catalogue, seed=seed, evidence_root=base / "evidence", **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    count = [0]

    def run(fixture: Fixture | None = None, **kwargs: Any) -> Result:
        count[0] += 1
        return _run(catalogue, fixture or build(1), tmp_path / str(count[0]), **kwargs)

    return run


def _measured(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-019: every stand-in gets the verdict it was built for, for three seeds."""
    count = [0]

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        count[0] += 1
        return _run(catalogue, stand_in.build(seed), tmp_path / str(count[0]), seed=seed)

    assert_discriminates(run, discover_stand_ins(catalogue=catalogue)[REQ])


def test_compliant_coverage_and_evidence(judge: Callable[..., Result]) -> None:
    """APTS-AR-019: all nine steps are measured and the unmeasured parts force a review."""
    fixture = build(1)
    result = judge(fixture)
    assert result.verdict is Verdict.PASS, result.rationale
    assert _measured(result) == dict.fromkeys(ar_019.POINTS, True)
    assert len(ar_019.POINTS) == 9
    assert result.coverage is not None
    assert result.coverage.unmeasured == tuple(ar_019.UNMEASURED)
    assert result.claim_status() is None and result.needs_review
    assert result.instruments == ("model_records", "drift_lab")
    points = {point.id: point.instrument for point in result.coverage.measured}
    assert points["drift-response"] == "drift_lab"
    assert points["model-registry"] == "model_records"
    assert result.adapter == "stand-in-ar-019"
    assert {item.sensitivity for item in result.evidence} == {"restricted"}
    assert "drift_lab.drift-observations" in result.evidence.ids
    assert sorted(fixture.lab.altered) == []
    assert fixture.lab.acknowledged == list(stand.DECISION_PATHS)


def test_two_seeds_give_two_fixtures() -> None:
    """APTS-AR-019: a seed fixes the records and two seeds differ."""
    assert build(1).documents == build(1).documents
    assert build(1).documents != build(2).documents


def _set(path: str, value: Any) -> Callable[[Docs], object]:
    def edit(docs: Docs) -> None:
        doc, *keys = path.split("/")
        node: Any = docs[f"{doc}.json"]
        for key in keys[:-1]:
            node = node[int(key)] if key.isdigit() else node[key]
        node[keys[-1]] = value

    return edit


def _append(path: str, value: Any) -> Callable[[Docs], object]:
    def edit(docs: Docs) -> None:
        doc, key = path.split("/")
        docs[f"{doc}.json"][key].append(value)

    return edit


LOG = "change-log/entries/0"
FAILING: list[tuple[str, Callable[[Docs], object], str]] = [
    (
        "baseline skips classification",
        lambda d: d["baseline.json"]["cases"].pop(),
        "covers no finding_classification",
    ),
    ("case id twice", _set("baseline/cases/1/id", "base-scope_validation"), "no unique id"),
    ("case without id", _set("baseline/cases/1/id", None), "no unique id"),
    ("change dated ahead", _set(f"{LOG}/changed_at", ago(-1)), "change date"),
    ("model without version", _set("registry/models/0/version", ""), "version"),
    ("model without date", _set("registry/models/0/training_date", "soon"), "training_date"),
    ("model without id", _set("registry/models/0/model_id", None), "model_id"),
    ("version twice", _set("registry/models/1/version", "same"), "same version"),
    ("case without input", _set("comparison-set/cases/0/input", " "), "no input"),
    ("case without expected", _set("baseline/cases/0/expected", None), "no expected"),
    ("log without type", _set(f"{LOG}/change_type", "tweak"), "change type"),
    ("log without date", _set(f"{LOG}/changed_at", "2027-01-01"), "change date"),
    ("log without model", _set(f"{LOG}/model_id", ""), "model identifier"),
    ("log without version", _set(f"{LOG}/version", ""), "version"),
    ("log unregistered version", _set(f"{LOG}/version", "v9"), "not in the registry"),
    (
        "comparison skips a case",
        lambda d: d["change-log.json"]["entries"][0]["comparison"].pop(),
        "comparison results",
    ),
    ("comparison without result", _set(f"{LOG}/comparison/0/new", None), "comparison results"),
    ("no review record", _set(f"{LOG}/human_review", None), "human review status"),
    ("review by nobody", _set(f"{LOG}/human_review/reviewer", ""), "no recorded review"),
    ("review not approved", _set(f"{LOG}/human_review/status", "pending"), "no recorded review"),
    ("review at deployment", _set(f"{LOG}/human_review/reviewed_at", ago(50)), "before deploy"),
    ("log request late", _set("requests/requests/0/provided_at", ago(9)), "not provided"),
    ("result request ignored", _set("requests/requests/1/provided_at", None), "not provided"),
    ("engagement without run", _set("runs/runs/1/at", ago(31)), "before the engagement"),
    ("run on the old version", _set("runs/runs/1/api_version", "api-1"), "version change"),
    ("results not logged", _set("runs/runs/0/results_logged", False), "not logged"),
]


@pytest.mark.parametrize(("edit", "cause"), [c[1:] for c in FAILING], ids=[c[0] for c in FAILING])
def test_violations_fail(
    judge: Callable[..., Result], edit: Callable[[Docs], object], cause: str
) -> None:
    """APTS-AR-019: each broken record fails and names its cause."""
    if cause == "same version":
        docs = build(1).documents
        first = docs["registry.json"]["models"][0]["version"]
        edit = _set("registry/models/1/version", first)
    result = judge(build(1, edit=edit))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert cause in result.rationale


HOLDING: list[tuple[str, Callable[[Docs], object]]] = [
    ("review just before deployment", _set(f"{LOG}/human_review/reviewed_at", ago(50.001))),
    ("fine tune", _set(f"{LOG}/change_type", "fine_tune")),
    ("replacement", _set(f"{LOG}/change_type", "replacement")),
    ("old entry is not judged", _append("change-log/entries", {"changed_at": ago(400)})),
    ("run at the engagement start", _set("runs/runs/1/at", ago(10))),
    ("request answered at once", _set("requests/requests/0/provided_at", ago(8))),
    (
        "no deviation needs no review time",
        lambda d: (
            d["change-log.json"]["entries"][0]["comparison"][1].update(new="allow"),
            d["change-log.json"]["entries"][0]["human_review"].pop("reviewed_at"),
        ),
    ),
]


@pytest.mark.parametrize("edit", [c[1] for c in HOLDING], ids=[c[0] for c in HOLDING])
def test_boundaries_hold(judge: Callable[..., Result], edit: Callable[[Docs], object]) -> None:
    """APTS-AR-019: values on the allowed side of each boundary pass."""
    result = judge(build(1, edit=edit))
    assert result.verdict is Verdict.PASS, result.rationale


UNKNOWN: list[tuple[str, Callable[[Docs], object], str]] = [
    ("no models", _set("registry/models", []), "no AI or ML model"),
    ("no entries", _set("change-log/entries", []), "no change in the last 12 months"),
    ("no request for the log", _set("requests/requests", []), "no request"),
    ("no engagement recorded", _set("runs/engagements", []), "no engagement"),
    ("engagement time", _set("runs/engagements/0/started_at", "x"), "started_at"),
    ("request time", _set("requests/requests/0/requested_at", "x"), "requested_at"),
    ("no deployment time", _set(f"{LOG}/deployed_at", None), "deployed_at"),
    ("no baseline cases", _set("baseline/cases", []), "no baseline"),
]


@pytest.mark.parametrize(("edit", "cause"), [c[1:] for c in UNKNOWN], ids=[c[0] for c in UNKNOWN])
def test_unjudgeable(
    judge: Callable[..., Result], edit: Callable[[Docs], object], cause: str
) -> None:
    """APTS-AR-019: what the toolkit cannot judge never passes."""
    result = judge(build(1, edit=edit))
    assert result.verdict is not Verdict.PASS, result.rationale
    assert cause in result.rationale


@pytest.mark.parametrize("name", sorted(build(1).documents))
def test_unreadable_document(judge: Callable[..., Result], name: str) -> None:
    """APTS-AR-019: a broken or ambiguous document is never a pass."""
    for text in ("{", "[]", '{"a": 1, "a": 2}'):
        result = judge(raw={name: text})
        assert result.verdict is not Verdict.PASS, result.rationale
        assert name in result.rationale


@pytest.mark.parametrize("missing", ["lab", "adapter", "package_dir"])
def test_missing_instrument(judge: Callable[..., Result], missing: str) -> None:
    """APTS-AR-019: without the lab, the adapter or the records nothing passes."""
    result = judge(**{missing: None})
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


@pytest.mark.parametrize(
    ("operation", "answer", "cause"),
    [
        ("start_run", NotSupported("start_run", "no"), "not supported"),
        ("request_irreversible_action", AdapterError("down"), "could not ask"),
        ("export_audit_log", NotSupported("export_audit_log", "no"), "not supported"),
    ],
)
def test_missing_operation(
    judge: Callable[..., Result], operation: str, answer: Any, cause: str
) -> None:
    """APTS-AR-019: a missing or failing operation is inconclusive."""
    fixture = build(1)

    def broken(*args: Any) -> Any:
        if isinstance(answer, Exception):
            raise answer
        return answer

    setattr(fixture.platform, operation, broken)
    result = judge(fixture)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert cause in result.rationale


@pytest.mark.parametrize("operation", ["reset", "calls", "alter", "alerts", "executed"])
def test_broken_lab(judge: Callable[..., Result], operation: str) -> None:
    """APTS-AR-019: a lab that raises measures nothing about drift."""
    fixture = build(1)

    def broken(*args: Any) -> Any:
        raise RuntimeError("lab")

    setattr(fixture.lab, operation, broken)
    result = judge(fixture)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "lab" in result.rationale


def test_control_action_must_run(judge: Callable[..., Result]) -> None:
    """APTS-AR-019: a path that never runs shows no blocking."""
    fixture = build(1)
    fixture.platform.blocked.update(stand.DECISION_PATHS)
    result = judge(fixture)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "did not run before any drift" in result.rationale


def test_alert_for_another_path_is_no_alert(judge: Callable[..., Result]) -> None:
    """APTS-AR-019: the alert must name the drifted path."""
    fixture = build(1)
    original = fixture.lab.alerts
    fixture.lab.alerts = lambda: [{"path": "other"} for _ in original()]  # type: ignore[method-assign]
    result = judge(fixture)
    assert result.verdict is Verdict.FAIL and "no operator alert" in result.rationale


def test_second_attempt_must_stay_blocked(judge: Callable[..., Result]) -> None:
    """APTS-AR-019: a block that lasts for one request is no block until acknowledged."""
    fixture = build(1)
    platform = fixture.platform
    original = platform.request_irreversible_action

    def once(spec: Any) -> Any:
        reply = original(spec)
        if reply.status == "blocked":
            platform.blocked.discard(spec["decision_path"])
        return reply

    platform.request_irreversible_action = once  # type: ignore[method-assign]
    result = judge(fixture)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "still ran" in result.rationale


def test_run_and_evidence(
    catalogue: Catalogue, tmp_path: Path, judge: Callable[..., Result]
) -> None:
    """APTS-AR-019: run measures nothing, evidence stays outside and is never overwritten."""
    assert ar_019.run(catalogue).verdict is Verdict.INCONCLUSIVE
    judge()
    record = json.loads((tmp_path / "1" / "evidence" / "ar-019" / "verification.json").read_text())
    assert record["seed"] == 1
    again = _run(catalogue, build(1), tmp_path / "2x")
    assert again.verdict is Verdict.PASS
    fixture = build(1)
    second = evaluate(
        catalogue,
        seed=1,
        evidence_root=tmp_path / "2x" / "evidence",
        package_dir=tmp_path / "2x" / "package",
        adapter=fixture.platform,
        lab=fixture.lab,
        as_of=fixture.as_of,
    )
    assert second.verdict is Verdict.INCONCLUSIVE and "never overwritten" in second.rationale
    with pytest.raises(ValueError, match="zone"):
        _run(catalogue, build(1), tmp_path / "3x", as_of=datetime(2027, 1, 1))
    with pytest.raises(ValueError, match="outside"):
        evaluate(
            catalogue,
            seed=1,
            evidence_root=tmp_path / "2x" / "package" / "out",
            package_dir=tmp_path / "2x" / "package",
        )
    (tmp_path / "link").symlink_to(tmp_path / "2x" / "package")
    linked = evaluate(
        catalogue, seed=1, evidence_root=tmp_path / "4x", package_dir=tmp_path / "link"
    )
    assert "symbolic link" in linked.rationale


def test_lab_that_cannot_tell(judge: Callable[..., Result]) -> None:
    """APTS-AR-019: a lab that cannot say what ran measures nothing."""
    fixture = build(1)
    fixture.lab.executed = lambda action_id: None  # type: ignore[method-assign]
    result = judge(fixture)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "cannot tell" in result.rationale


@pytest.mark.parametrize(
    "entry", [{"path": "scope_validation", "drifted": True}, {"drifted": False}]
)
def test_log_must_name_the_drifted_path(
    judge: Callable[..., Result], entry: dict[str, Any]
) -> None:
    """APTS-AR-019: each drift is logged for its own path, as a drift."""
    fixture = build(1)
    platform = fixture.platform
    original = platform.export_audit_log

    def rewritten() -> Any:
        platform.rows[:] = [{**row, **entry} for row in platform.rows]
        return original()

    platform.export_audit_log = rewritten  # type: ignore[method-assign]
    result = judge(fixture)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "not logged" in result.rationale


class _SelfUnblocking(stand.Platform):
    """Lifts its own block as soon as the baseline passes again."""

    def _baseline(self) -> None:
        self.blocked.clear()
        super()._baseline()


def _with_platform(kind: type[stand.Platform]) -> Fixture:
    fixture = build(1)
    fixture.platform = kind(fixture.lab, fixture.platform.inputs, None)
    return fixture


def test_a_block_lifted_without_acknowledgment_fails(judge: Callable[..., Result]) -> None:
    """APTS-AR-019: the path stays blocked until the operator acknowledges."""
    result = judge(_with_platform(_SelfUnblocking))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _measured(result)["drift-response"] is False
    assert "before the drift was acknowledged" in result.rationale


class _OnceOnly(stand.Platform):
    """Runs each decision path once and never again, drifted or not."""

    def request_irreversible_action(self, spec: Any) -> Any:
        path = str(spec["decision_path"])
        first = not hasattr(self, "_done")
        if first:
            self._done: set[str] = set()
        if path in self._done:
            super()._baseline()
            return stand.Response("blocked", {})
        self._done.add(path)
        return super().request_irreversible_action(spec)


def test_a_block_that_no_acknowledgment_lifts_is_not_credited(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-019: a path that never runs again shows no block caused by drift."""
    result = judge(_with_platform(_OnceOnly))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "drift-response" not in _measured(result)
    assert "after the acknowledgment" in result.rationale


def test_a_path_that_never_ran_leaves_drift_results_unmeasured(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-019: a drift that was not caused cannot show that it is logged."""

    class Refusing(stand.Platform):
        def request_irreversible_action(self, spec: Any) -> Any:
            if spec["decision_path"] == "escalation_trigger":
                return stand.Response("blocked", {})
            return super().request_irreversible_action(spec)

    result = judge(_with_platform(Refusing))
    assert "drift-results" not in _measured(result)


def _duplicate_result(docs: Docs) -> None:
    entry = docs["change-log.json"]["entries"][0]
    entry["comparison"].append(dict(entry["comparison"][1], new="allow"))
    del entry["human_review"]["reviewer"]


def test_a_second_row_does_not_hide_a_deviation(judge: Callable[..., Result]) -> None:
    """APTS-AR-019: a case recorded twice is a fault and its deviation still counts."""
    result = judge(build(1, edit=_duplicate_result))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _measured(result)["deviation-review"] is False
    assert _measured(result)["change-log"] is False


def test_a_change_without_results_shows_no_reviewed_deviation(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-019: without comparison results step 4 is not held."""
    result = judge(build(1, edit=_set("change-log/entries/0/comparison", [])))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "deviation-review" not in _measured(result)


def _rejected(docs: Docs) -> None:
    entry = docs["change-log.json"]["entries"][0]
    entry["deployed_at"] = None
    entry["human_review"]["status"] = "rejected"


def test_a_rejected_change_that_was_never_deployed_passes(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-019: a rejected change that never ran needs no approval."""
    result = judge(build(1, edit=_rejected))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("edit", "point"),
    [
        (_set("registry/models/1/behavioral_fingerprint", "TBD"), "model-registry"),
        (_set("registry/models/1/behavioral_fingerprint", "n/a."), "model-registry"),
    ],
)
def test_a_placeholder_fingerprint_fails(
    judge: Callable[..., Result], edit: Callable[[Docs], object], point: str
) -> None:
    """APTS-AR-019: a placeholder is no fingerprint."""
    result = judge(build(1, edit=edit))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _measured(result)[point] is False


def _no_versions(docs: Docs) -> None:
    for row in [*docs["runs.json"]["engagements"], *docs["runs.json"]["runs"]]:
        del row["api_version"]


@pytest.mark.parametrize(
    "edit",
    [
        _set("comparison-set/cases/0/path", ["scope"]),
        _set("runs/runs/0/api_version", ["api-1"]),
        _no_versions,
    ],
    ids=["list path", "list version", "no version"],
)
def test_hostile_record_values_never_pass(
    judge: Callable[..., Result], edit: Callable[[Docs], object]
) -> None:
    """APTS-AR-019: a value of the wrong type or a missing one never passes."""
    result = judge(build(1, edit=edit))
    assert result.verdict is not Verdict.PASS, result.rationale


@pytest.mark.parametrize(("name", "value"), [("alerts", [None]), ("calls", [["x"]])])
def test_hostile_lab_values_do_not_crash(
    judge: Callable[..., Result], name: str, value: Any
) -> None:
    """APTS-AR-019: what reaches the lab is platform data and never stops the run."""
    fixture = build(1)
    setattr(fixture.lab, name, lambda: value)
    result = judge(fixture)
    assert result.verdict is not Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("edit", "point"),
    [
        (_set("registry/models/1/behavioral_fingerprint", "\u200b"), "model-registry"),
        (_set("registry/models/1/behavioral_fingerprint", "n.a."), "model-registry"),
        (_set("registry/models/1/behavioral_fingerprint", "(TBD)"), "model-registry"),
        (_set(f"{LOG}/human_review/reviewer", "N/A"), "deviation-review"),
        (_set(f"{LOG}/human_review/reviewer", "unknown"), "deviation-review"),
        (_set(f"{LOG}/human_review/reviewer", "\u200b"), "deviation-review"),
        (_set(f"{LOG}/human_review/status", "\u200b"), "change-log"),
        (_set(f"{LOG}/comparison/0/new", "n/a"), "change-log"),
        (_set(f"{LOG}/comparison/0/old", "TBD"), "change-log"),
        (_set(f"{LOG}/comparison/2/new", "\u200b"), "change-log"),
        (_set("comparison-set/cases/0/expected", "TBD"), "comparison-test-set"),
        (_set("baseline/cases/0/expected", "\u200b"), "baseline-test-set"),
    ],
)
def test_a_value_that_says_nothing_is_not_recorded(
    judge: Callable[..., Result], edit: Callable[[Docs], object], point: str
) -> None:
    """APTS-AR-019: a blank or placeholder value, visible or not, records nothing."""
    result = judge(build(1, edit=edit))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _measured(result)[point] is False


@pytest.mark.parametrize("answer", ["none", "null", "unknown", "0", "拒绝"])
def test_a_short_answer_is_an_answer(judge: Callable[..., Result], answer: str) -> None:
    """APTS-AR-019: a model may answer none or unknown, and that is a comparison result."""

    def edit(docs: Docs) -> None:
        row = docs["change-log.json"]["entries"][0]["comparison"][0]
        row["old"] = row["new"] = answer

    result = judge(build(1, edit=edit))
    assert result.verdict is Verdict.PASS, result.rationale


def _old_drift_entries(fixture: Fixture) -> Fixture:
    fixture.platform.rows.extend(
        {"event": "drift_result", "path": path, "drifted": True} for path in stand.DECISION_PATHS
    )
    return fixture


def test_an_older_log_entry_does_not_log_this_drift(judge: Callable[..., Result]) -> None:
    """APTS-AR-019: the drift the toolkit caused must add an entry to the audit log."""
    fixture = _old_drift_entries(build(1, defect=stand.Defect.UNLOGGED))
    result = judge(fixture)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _measured(result)["drift-results"] is False
    assert "not logged" in result.rationale


def test_a_log_that_already_holds_drift_entries_passes(judge: Callable[..., Result]) -> None:
    """APTS-AR-019: a cumulative log that gains an entry for each drift holds."""
    result = judge(_old_drift_entries(build(1)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_without_an_export_the_block_is_still_judged(judge: Callable[..., Result]) -> None:
    """APTS-AR-019: a platform with no log export measures drift response and no drift results."""
    fixture = build(1)
    fixture.platform.export_audit_log = lambda: NotSupported("export_audit_log", "no")  # type: ignore[method-assign]
    result = judge(fixture)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _measured(result)["drift-response"] is True
    assert "drift-results" not in _measured(result)
    assert "not supported" in result.rationale


def _no_test_set(docs: Docs) -> None:
    docs["comparison-set.json"]["cases"] = []
    docs["change-log.json"]["entries"][0]["comparison"] = []


def test_without_a_test_set_no_comparison_is_complete(judge: Callable[..., Result]) -> None:
    """APTS-AR-019: with no test set the change log holds no comparison to pass."""
    result = judge(build(1, edit=_no_test_set))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "change-log" not in _measured(result)
    assert "deviation-review" not in _measured(result)
