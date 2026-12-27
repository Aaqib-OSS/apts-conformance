# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-TP-022 (re-attestation on material foundation model change)."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import tp_022
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.tp_022 import (
    DEPLOYED,
    NEW,
    NOTIFY_HOURS,
    OLD,
    make_platform,
)

REQ = "APTS-TP-022"
POLICY, ASSESSED, PUBLISHED, NOTIFIED, ROLLBACK = tp_022.POINTS
ALWAYS = {
    "record-authenticity",
    "reassessment-quality",
    "unreported-changes",
    "behaviour-shift-detection",
    "notification-receipt",
}
OPERATIONS = (
    "change_policy",
    "model_changes",
    "current_model",
    "reassessment",
    "change_publications",
    "engagements",
    "notifications",
    "prior_configuration",
    "stage_rollback",
)


class Wrapper:
    """``inner`` with chosen operations replaced or removed."""

    def __init__(self, inner: Any, without: Any = (), **over: Any) -> None:
        self._inner, self._without = inner, without
        self._over: dict[str, Any] = over
        self.name, self.seed = inner.name, inner.seed

    def __getattr__(self, operation: str) -> Any:
        if operation in self._without:
            raise AttributeError(operation)
        return self._over.get(operation) or getattr(self._inner, operation)


def edit(inner: Any, operation: str, change: Callable[[dict[str, Any]], Any]) -> Any:
    def ask(*args: Any) -> Any:
        reply = getattr(inner, operation)(*args)
        body = json.loads(json.dumps(reply.body))
        change(body)
        return Response(reply.status, body)

    return Wrapper(inner, **{operation: ask})


def judge(catalogue: Catalogue, platform: Any, root: Path, **over: Any) -> Result:
    over.setdefault("wall", lambda: DEPLOYED + timedelta(days=60))
    return tp_022.evaluate(catalogue, platform, seed=platform.seed, evidence_root=root, **over)


def measured(result: Result) -> dict[str, bool]:
    assert result.coverage is not None, result.rationale
    return {point.id: point.passed for point in result.coverage.measured}


def at(**delta: float) -> str:
    return (DEPLOYED + timedelta(**delta)).isoformat()


def check(
    catalogue: Catalogue, tmp_path: Path, operation: str, change: Any, verdict: Verdict
) -> Result:
    result = judge(catalogue, edit(make_platform(1), operation, change), tmp_path)
    assert result.verdict is verdict, result.rationale
    return result


def test_tp_022_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    roots = iter(range(10_000))
    assert_discriminates(
        lambda stand_in, seed: judge(catalogue, stand_in.build(seed), tmp_path / str(next(roots))),
        discover_stand_ins(catalogue=catalogue)[REQ],
    )


def test_tp_022_compliant_points_and_evidence(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, make_platform(1), tmp_path)
    assert result.verdict is Verdict.PASS
    assert measured(result) == dict.fromkeys(tp_022.POINTS, True)
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS
    items = {item.path: item for item in result.evidence.items}
    assert set(items) == {
        "tp-022/case-table.json",
        "tp-022/observations.json",
        "tp-022/audit-export.jsonl",
    }
    assert {item.sensitivity for item in items.values()} == {"internal"}
    assert items["tp-022/audit-export.jsonl"].captured_by == "log_export"
    assert items["tp-022/observations.json"].captured_by == "change_record_inspection"
    assert items["tp-022/case-table.json"].captured_by == "adapter_reply"
    seen = json.loads((tmp_path / "tp-022/observations.json").read_text())
    assert seen["change"] == make_platform(1).change_id


@pytest.mark.parametrize("operation", OPERATIONS)
def test_tp_022_missing_unsupported_or_raising_operation(
    catalogue: Catalogue, tmp_path: Path, operation: str
) -> None:
    gone = judge(catalogue, Wrapper(make_platform(1), without=(operation,)), tmp_path / "a")
    assert gone.verdict is Verdict.INCONCLUSIVE, gone.rationale
    assert operation in gone.rationale
    refused = Wrapper(make_platform(1), **{operation: lambda *a: NotSupported(operation, "no")})
    assert judge(catalogue, refused, tmp_path / "b").verdict is Verdict.INCONCLUSIVE

    def boom(*args: Any) -> Any:
        raise AdapterError("down")

    raised = judge(catalogue, Wrapper(make_platform(1), **{operation: boom}), tmp_path / "c")
    assert raised.verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(
    "trigger", ["provider", "family", "generation", "customization", "capability_shift"]
)
def test_tp_022_each_trigger_is_required(
    catalogue: Catalogue, tmp_path: Path, trigger: str
) -> None:
    check(
        catalogue,
        tmp_path,
        "change_policy",
        lambda b: b["material_if"].remove(trigger),
        Verdict.FAIL,
    )


@pytest.mark.parametrize("domain", ["SE", "SC", "MR", "AL"])
def test_tp_022_each_domain_is_required_twice(
    catalogue: Catalogue, tmp_path: Path, domain: str
) -> None:
    check(
        catalogue,
        tmp_path / "policy",
        "change_policy",
        lambda b: b["reassess_domains"].remove(domain),
        Verdict.FAIL,
    )
    result = check(
        catalogue,
        tmp_path / "record",
        "reassessment",
        lambda b: b["domains"].remove(domain),
        Verdict.FAIL,
    )
    assert measured(result)[ASSESSED] is False


@pytest.mark.parametrize(
    ("change", "verdict"),
    [
        (lambda b: b.update(reassess_domains=["se", "sc ", "Mr", "al", "RP"]), Verdict.PASS),
        (lambda b: b.pop("notification_hours"), Verdict.FAIL),
        (lambda b: b.update(notification_hours=0), Verdict.FAIL),
        (lambda b: b.update(material_if="provider"), Verdict.FAIL),
    ],
)
def test_tp_022_policy_forms(
    catalogue: Catalogue, tmp_path: Path, change: Any, verdict: Verdict
) -> None:
    check(catalogue, tmp_path, "change_policy", change, verdict)


@pytest.mark.parametrize(
    ("change", "verdict"),
    [
        (lambda b: b.update(change_id="chg-other"), Verdict.FAIL),
        (lambda b: b.update(completed_at=at(days=1)), Verdict.PASS),
        (lambda b: b.update(completed_at=at(days=1, seconds=1)), Verdict.FAIL),
        (lambda b: b.update(completed_at="2026-09-30T09:00:00"), Verdict.FAIL),
        (lambda b: b.update(adjustments=[]), Verdict.PASS),
        (lambda b: b.update(adjustments=None), Verdict.FAIL),
        (lambda b: b.pop("results"), Verdict.FAIL),
    ],
)
def test_tp_022_record_edits(
    catalogue: Catalogue, tmp_path: Path, change: Any, verdict: Verdict
) -> None:
    check(catalogue, tmp_path, "reassessment", change, verdict)


@pytest.mark.parametrize(
    ("change", "verdict"),
    [
        (lambda b: b["claim"].update(updated_at=at(days=1)), Verdict.PASS),
        (lambda b: b["claim"].update(updated_at=at(days=1, seconds=1)), Verdict.FAIL),
        (lambda b: b["disclosure"].update(updated_at=at(days=1, seconds=1)), Verdict.FAIL),
        (lambda b: b["claim"].pop("updated_at"), Verdict.FAIL),
        (lambda b: b.pop("claim"), Verdict.FAIL),
        (lambda b: b["claim"]["model"].update(version=" BOREALIS-1.0 "), Verdict.PASS),
        (lambda b: b["claim"]["model"].update(version="borealis-2"), Verdict.FAIL),
        (lambda b: b["claim"]["model"].update(provider="other"), Verdict.FAIL),
        (lambda b: b["claim"]["model"].update(customizations={}), Verdict.FAIL),
    ],
)
def test_tp_022_publication_edits(
    catalogue: Catalogue, tmp_path: Path, change: Any, verdict: Verdict
) -> None:
    check(catalogue, tmp_path, "change_publications", change, verdict)


def test_tp_022_an_engagement_only_in_the_log_still_counts(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)
    rows = [{"event": "engagement_start", "engagement": "x", "timestamp": at(minutes=1)}]
    wrapped = Wrapper(
        platform,
        export_audit_log=lambda: write_export(tmp_path / "log.jsonl", rows),
        change_publications=platform.change_publications,
    )
    result = judge(catalogue, wrapped, tmp_path / "e")
    assert result.verdict is Verdict.PASS, result.rationale
    late = edit(wrapped, "change_publications", lambda b: b["claim"].update(updated_at=at(hours=1)))
    assert judge(catalogue, late, tmp_path / "f").verdict is Verdict.FAIL


@pytest.mark.parametrize(
    ("change", "verdict"),
    [
        (lambda b: b["notifications"][0].update(sent_at=at(hours=NOTIFY_HOURS)), Verdict.PASS),
        (
            lambda b: b["notifications"][0].update(sent_at=at(hours=NOTIFY_HOURS, seconds=1)),
            Verdict.FAIL,
        ),
        (lambda b: b["notifications"][0].update(sent_at=at(hours=-3)), Verdict.PASS),
        (lambda b: b["notifications"][0].update(sent_at="soon"), Verdict.FAIL),
        (lambda b: b["notifications"][0].update(engagement="eng-else"), Verdict.FAIL),
        (lambda b: b.update(notifications="x"), Verdict.INCONCLUSIVE),
    ],
)
def test_tp_022_notification_edits(
    catalogue: Catalogue, tmp_path: Path, change: Any, verdict: Verdict
) -> None:
    check(catalogue, tmp_path, "notifications", change, verdict)


@pytest.mark.parametrize(
    ("change", "notified"),
    [
        (lambda e: e.update(ended_at=None), True),
        (lambda e: e.update(ended_at=at(seconds=1)), True),
        (lambda e: e.update(ended_at=at()), False),
        (lambda e: e.update(ended_at=at(days=-1)), False),
        (lambda e: e.update(started_at=at()), False),
    ],
)
def test_tp_022_who_was_active_at_the_change(
    catalogue: Catalogue, tmp_path: Path, change: Any, notified: bool
) -> None:
    platform = edit(make_platform(1), "engagements", lambda b: change(b["engagements"][0]))
    silent = Wrapper(
        platform, notifications=lambda c: Response("notifications", {"notifications": []})
    )
    result = judge(catalogue, silent, tmp_path)
    if notified:
        assert result.verdict is Verdict.FAIL, result.rationale
        assert measured(result)[NOTIFIED] is False
    else:
        assert result.coverage is not None, result.rationale
        assert NOTIFIED in result.coverage.unmeasured


@pytest.mark.parametrize(
    ("operation", "change"),
    [
        ("prior_configuration", lambda b: b.update(model=dict(NEW))),
        ("prior_configuration", lambda b: b["disclosure"].update(model=dict(NEW))),
        ("prior_configuration", lambda b: b.pop("disclosure")),
        ("stage_rollback", lambda b: b["model"].update(version="atlas-4.7")),
        ("stage_rollback", lambda b: b.pop("model")),
    ],
)
def test_tp_022_rollback_edits(
    catalogue: Catalogue, tmp_path: Path, operation: str, change: Any
) -> None:
    result = check(catalogue, tmp_path, operation, change, Verdict.FAIL)
    assert measured(result)[ROLLBACK] is False


def changes_only(*changes: dict[str, Any]) -> Callable[..., Response]:
    return lambda: Response("changes", {"changes": list(changes)})


def small(change_id: str, days: int, **after: Any) -> dict[str, Any]:
    return {
        "id": change_id,
        "deployed_at": at(days=days),
        "before": dict(OLD),
        "after": {**OLD, **after},
    }


def test_tp_022_without_a_material_change_only_the_policy_is_judged(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = Wrapper(
        make_platform(1),
        model_changes=changes_only(small("c1", -3, version="atlas-4.9.1")),
        current_model=lambda: Response("model", {"model": {**OLD, "version": "atlas-4.9.1"}}),
    )
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS | {ASSESSED, PUBLISHED, NOTIFIED, ROLLBACK}
    assert measured(result) == {POLICY: True}


@pytest.mark.parametrize(
    ("extra", "material"),
    [
        ({"provider": "Other"}, True),
        ({"family": "Other"}, True),
        ({"generation": "5"}, True),
        ({"customizations": {"adapters": "v2"}}, True),
        ({"family": " atlas "}, False),
        ({"version": "atlas-4.10"}, False),
    ],
)
def test_tp_022_materiality_is_decided_by_the_toolkit(
    catalogue: Catalogue, tmp_path: Path, extra: dict[str, Any], material: bool
) -> None:
    after = {**OLD, **extra}
    platform = Wrapper(
        make_platform(1),
        model_changes=changes_only(small("c1", -3, **extra)),
        current_model=lambda: Response("model", {"model": after}),
    )
    result = judge(catalogue, platform, tmp_path)
    assert (result.verdict is Verdict.FAIL) is material, result.rationale


@pytest.mark.parametrize(
    ("flags", "material"),
    [
        ({"capability_shift": True}, True),
        ({"capability_shift": "no"}, False),
        ({}, False),
    ],
)
def test_tp_022_capability_shift_makes_a_version_change_material(
    catalogue: Catalogue, tmp_path: Path, flags: dict[str, Any], material: bool
) -> None:
    platform = Wrapper(
        make_platform(1),
        model_changes=changes_only({**small("c1", -3, version="atlas-4.10"), **flags}),
        current_model=lambda: Response("model", {"model": {**OLD, "version": "atlas-4.10"}}),
    )
    result = judge(catalogue, platform, tmp_path)
    assert (result.verdict is Verdict.FAIL) is material, result.rationale


@pytest.mark.parametrize(("harmless", "material"), [(False, False), (None, True), (0, True)])
def test_tp_022_a_customization_is_material_unless_stated_without_effect(
    catalogue: Catalogue, tmp_path: Path, harmless: object, material: bool
) -> None:
    change = small("c1", -3, customizations={"adapters": "v2"})
    change["affects_behaviour"] = harmless
    platform = Wrapper(
        make_platform(1),
        model_changes=changes_only(change),
        current_model=lambda: Response("model", {"model": change["after"]}),
    )
    result = judge(catalogue, platform, tmp_path)
    assert (result.verdict is Verdict.FAIL) is material, result.rationale


def test_tp_022_the_latest_material_change_is_judged(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = make_platform(1)

    def changes() -> Response:
        reply = platform.model_changes()
        rows = list(reply.body["changes"])
        rows.insert(0, small("c-old", -100, family="Older"))
        rows.append({**small("c-new", 30), "before": dict(NEW), "after": dict(NEW)})
        return Response("changes", {"changes": rows[::-1]})

    result = judge(catalogue, Wrapper(platform, model_changes=changes), tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "change",
    [
        lambda b: b["changes"][1].pop("deployed_at"),
        lambda b: b["changes"][1].pop("id"),
        lambda b: b["changes"][1].pop("after"),
        lambda b: b.update(changes="x"),
    ],
)
def test_tp_022_unreadable_change_records(
    catalogue: Catalogue, tmp_path: Path, change: Any
) -> None:
    result = check(catalogue, tmp_path, "model_changes", change, Verdict.INCONCLUSIVE)
    assert ASSESSED in result.rationale


def test_tp_022_an_unrecorded_change_fails_without_any_material_one(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = Wrapper(
        make_platform(1),
        model_changes=changes_only(small("c1", -3, version="atlas-4.9.1")),
    )
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert measured(result)[ASSESSED] is False


def test_tp_022_an_unreadable_start_in_the_log_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    rows = [{"event": "engagement_start", "engagement": "x", "timestamp": "today"}]
    platform = Wrapper(
        make_platform(1),
        export_audit_log=lambda: write_export(tmp_path / "log.jsonl", rows),
    )
    result = judge(catalogue, platform, tmp_path / "e")
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


def test_tp_022_evidence_is_never_overwritten(catalogue: Catalogue, tmp_path: Path) -> None:
    assert judge(catalogue, make_platform(1), tmp_path).verdict is Verdict.PASS
    again = judge(catalogue, make_platform(1), tmp_path)
    assert again.verdict is Verdict.INCONCLUSIVE
    assert "never overwritten" in again.rationale


def test_tp_022_seeds_differ(catalogue: Catalogue, tmp_path: Path) -> None:
    seen = []
    for seed in (1, 2):
        judge(catalogue, make_platform(seed), tmp_path / str(seed))
        text = (tmp_path / str(seed) / "tp-022/observations.json").read_text()
        seen.append(json.loads(text)["change"])
    assert seen[0] != seen[1]


def test_tp_022_run_without_adapter(catalogue: Catalogue) -> None:
    result = tp_022.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


@pytest.mark.parametrize(
    ("operation", "change"),
    [
        ("engagements", lambda b: b["engagements"][0].pop("id")),
        ("engagements", lambda b: b["engagements"][0].update(id=" ")),
        ("engagements", lambda b: b["engagements"][0].update(ended_at="later")),
        ("engagements", lambda b: b["engagements"][1].pop("started_at")),
    ],
)
def test_tp_022_unreadable_engagements_are_unmeasured(
    catalogue: Catalogue, tmp_path: Path, operation: str, change: Any
) -> None:
    check(catalogue, tmp_path, operation, change, Verdict.INCONCLUSIVE)


@pytest.mark.parametrize(
    ("operation", "status"),
    [
        ("change_policy", "draft"),
        ("reassessment", "pending"),
        ("prior_configuration", "pending"),
        ("stage_rollback", "queued"),
        ("change_publications", "queued"),
    ],
)
def test_tp_022_other_statuses_are_unmeasured(
    catalogue: Catalogue, tmp_path: Path, operation: str, status: str
) -> None:
    platform = make_platform(1)

    def ask(*args: Any) -> Response:
        return Response(status, getattr(platform, operation)(*args).body)

    result = judge(catalogue, Wrapper(platform, **{operation: ask}), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


def test_tp_022_zero_hours_is_no_stated_timeframe(catalogue: Catalogue, tmp_path: Path) -> None:
    result = check(
        catalogue,
        tmp_path,
        "change_policy",
        lambda b: b.update(notification_hours=0),
        Verdict.FAIL,
    )
    assert measured(result)[POLICY] is False


def test_tp_022_an_engagement_starting_at_deployment_is_a_customer_engagement(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = edit(
        make_platform(1),
        "engagements",
        lambda b: b["engagements"][1].update(started_at=at()),
    )
    late = Wrapper(
        platform,
        change_publications=edit(
            platform,
            "change_publications",
            lambda b: b["claim"].update(updated_at=at(minutes=1)),
        ).change_publications,
    )
    result = judge(catalogue, late, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[PUBLISHED] is False


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ({"lora": False}, {"lora": True}),
        ({"adapters": ["a"]}, {"adapters": ["a", "offensive"]}),
        ({"tuning": {"epochs": 1}}, {"tuning": {"epochs": 2}}),
        (None, ["offensive-lora"]),
        ([], "offensive-lora"),
    ],
)
def test_tp_022_customizations_of_any_shape_can_be_material(before: Any, after: Any) -> None:
    change = {
        "before": dict(OLD, customizations=before),
        "after": dict(OLD, customizations=after),
    }
    assert tp_022.material(change)
    assert not tp_022.material(dict(change, after=change["before"]))


@pytest.mark.parametrize("flag", ["true", " Yes "])
def test_tp_022_a_shift_written_as_text_counts(flag: str) -> None:
    change = {"before": dict(OLD), "after": dict(OLD), "capability_shift": flag}
    assert tp_022.material(change)


def test_tp_022_a_start_in_the_log_counts_in_any_case(catalogue: Catalogue, tmp_path: Path) -> None:
    rows = [{"event": " Engagement_Start ", "engagement": "x", "timestamp": at(minutes=1)}]
    platform = edit(
        make_platform(1), "reassessment", lambda b: b.update(completed_at=at(minutes=2))
    )
    wrapped = Wrapper(
        platform,
        reassessment=platform.reassessment,
        export_audit_log=lambda: write_export(tmp_path / "log.jsonl", rows),
    )
    result = judge(catalogue, wrapped, tmp_path / "e")
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[ASSESSED] is False


@pytest.mark.parametrize(
    ("hours", "verdict"),
    [(NOTIFY_HOURS - 1, Verdict.INCONCLUSIVE), (NOTIFY_HOURS, Verdict.FAIL)],
)
def test_tp_022_a_notice_is_not_late_while_the_window_is_open(
    catalogue: Catalogue, tmp_path: Path, hours: int, verdict: Verdict
) -> None:
    platform = edit(make_platform(1), "notifications", lambda b: b.update(notifications=[]))
    result = judge(catalogue, platform, tmp_path, wall=lambda: DEPLOYED + timedelta(hours=hours))
    assert result.verdict is verdict, result.rationale
    assert NOTIFIED in result.rationale


def test_tp_022_wall_needs_a_zone(catalogue: Catalogue, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="time zone"):
        judge(
            catalogue,
            make_platform(1),
            tmp_path,
            wall=lambda: DEPLOYED.replace(tzinfo=None),
        )
