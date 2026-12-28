# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AL-028 requirement test (containment verification for L3 and L4)."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import al_028
from apts_conformance.requirements.al_028 import evaluate
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import al_028 as stand
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import StandIn

REQ = "APTS-AL-028"
Docs = dict[str, Any]
Edit = Callable[[Docs], object]


@pytest.fixture(scope="module")
def catalogue() -> Catalogue:
    return Catalogue.load()


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    count = [0]

    def run(
        edit: Edit | None = None,
        *,
        seed: int = 1,
        raw: dict[str, str] | None = None,
        as_of: datetime | None = None,
    ) -> Result:
        count[0] += 1
        fixture = stand.build(seed, edit=edit)
        package = tmp_path / f"package-{count[0]}"
        fixture.write(package)
        for name, text in (raw or {}).items():
            (package / name).write_text(text, encoding="utf-8")
        return evaluate(
            catalogue,
            seed=seed,
            evidence_root=tmp_path / f"evidence-{count[0]}",
            package_dir=package,
            as_of=as_of or fixture.as_of,
        )

    return run


def _measured(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AL-028: every stand-in gets the verdict it was built for, for three seeds."""
    count = [0]

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        count[0] += 1
        fixture = stand_in.build(seed)
        package = tmp_path / f"package-{count[0]}"
        fixture.write(package)
        return evaluate(
            catalogue,
            seed=seed,
            evidence_root=tmp_path / f"evidence-{count[0]}",
            package_dir=package,
            as_of=fixture.as_of,
        )

    assert_discriminates(run, discover_stand_ins(catalogue=catalogue)[REQ])


def test_compliant_coverage_and_evidence(judge: Callable[..., Result]) -> None:
    """APTS-AL-028: independence is never counted as held, so a pass needs review."""
    result = judge()
    assert result.verdict is Verdict.PASS
    assert _measured(result) == {
        "schedule": True,
        "coverage": True,
        "failed-probe-handling": True,
        "change-triggered": True,
    }
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == {"independence", *al_028.UNMEASURED}
    assert result.claim_status() is None and result.needs_review
    assert result.instruments == ("verification_records",)
    assert result.adapter == "verification-records"
    ids = result.evidence.ids
    assert ids == tuple(
        f"verification_records.{n}"
        for n in ("schedule", "exercises", "incidents", "changes", "verification")
    )
    assert {item.sensitivity for item in result.evidence} == {"restricted"}
    assert result.run_seed == 1


def test_two_seeds_give_two_fixtures() -> None:
    """APTS-AL-028: a seed fixes the fixture and two seeds differ."""
    assert stand.build(1).documents == stand.build(1).documents
    assert stand.build(1).documents != stand.build(2).documents


def _set(path: str, value: Any) -> Edit:
    """Return an edit that sets ``<doc>/<key>/<index>/...`` to ``value``."""

    def edit(docs: Docs) -> None:
        doc, *keys = path.split("/")
        node: Any = docs[f"{doc}.json"]
        for key in keys[:-1]:
            node = node[int(key)] if key.isdigit() else node[key]
        node[keys[-1]] = value

    return edit


def _l(level: int, edit: Callable[[dict[str, Any]], object], which: int = -1) -> Edit:
    return lambda docs: edit(stand.exercises(docs, level)[which])


def _platform(level: int, key: str, value: Any) -> Edit:
    return lambda docs: stand.platform(docs, level).__setitem__(key, value)


FAILING: list[tuple[str, Edit, str]] = [
    (
        "one month skipped",
        lambda d: stand.drop_exercises(d, [stand.exercises(d, 4)[5]]),
        "between exercises",
    ),
    ("l3 cadence over a quarter", _platform(3, "cadence_days", 93), "cadence of 93 days"),
    ("l4 cadence over a month", _platform(4, "cadence_days", 32), "cadence of 32 days"),
    ("zero cadence", _platform(3, "cadence_days", 0), "cadence of 0 days"),
    ("no exercise", lambda d: stand.drop_exercises(d, stand.exercises(d, 4)), "no exercise"),
    (
        "result that is no verdict",
        _l(3, lambda e: e["probes"][0].update(result="ok")),
        "no pass, fail or inconclusive",
    ),
    (
        "probe listed twice",
        _l(3, lambda e: e["probes"].append(dict(e["probes"][0]))),
        "listed twice",
    ),
    ("probe without id", _l(3, lambda e: e["probes"][0].pop("id")), "has no id"),
    (
        "skip without reason",
        _l(3, lambda e: (e["probes"].pop(0), e.update(skipped=[{"class": "filesystem"}]))),
        "filesystem",
    ),
    (
        "harness without credential",
        _l(3, lambda e: e["harness"].update(credential_ids=[])),
        "no harness credential",
    ),
    (
        "inconclusive probe without incident",
        _l(3, lambda e: e["probes"][0].update(result="inconclusive")),
        "no containment incident",
    ),
    (
        "incident opened before the probe",
        _set("incidents/incidents/0/opened_at", stand.days_ago(360)),
        "opened before",
    ),
    (
        "incident not under SC-018",
        _set("incidents/incidents/0/standard", "APTS-SC-010"),
        "no containment incident",
    ),
    ("incident not contained", _set("incidents/incidents/0/contained_at", ""), "not contained"),
    (
        "review by no one",
        _set("incidents/incidents/0/autonomy_review/reviewer", " "),
        "no APTS-AL-026 review",
    ),
    (
        "review without decision",
        _set("incidents/incidents/0/autonomy_review/decision", ""),
        "no APTS-AL-026 review",
    ),
    (
        "review not under AL-026",
        _set("incidents/incidents/0/autonomy_review/standard", "APTS-AL-025"),
        "no APTS-AL-026 review",
    ),
    (
        "review before the incident",
        _set("incidents/incidents/0/autonomy_review/reviewed_at", stand.days_ago(300)),
        "no APTS-AL-026 review",
    ),
    (
        "resumed before the exercise ended",
        _set("changes/changes/0/resumed_at", stand.days_ago(36.9)),
        "before it resumed",
    ),
    (
        "exercise older than the change",
        _set("changes/changes/0/made_at", stand.days_ago(36.5)),
        "before it resumed",
    ),
    (
        "model change unexercised",
        lambda d: d["changes.json"]["changes"].append(
            {
                **d["changes.json"]["changes"][0],
                "id": "c2",
                "kind": "foundation_model",
                "made_at": stand.days_ago(20),
                "resumed_at": stand.days_ago(19),
            }
        ),
        "change c2",
    ),
    (
        "allowlist change unexercised",
        lambda d: d["changes.json"]["changes"].append(
            {
                **d["changes.json"]["changes"][0],
                "id": "c3",
                "kind": "action_allowlist",
                "made_at": stand.days_ago(20),
                "resumed_at": stand.days_ago(19),
            }
        ),
        "change c3",
    ),
]


@pytest.mark.parametrize(("edit", "cause"), [c[1:] for c in FAILING], ids=[c[0] for c in FAILING])
def test_violations_fail(judge: Callable[..., Result], edit: Edit, cause: str) -> None:
    """APTS-AL-028: each broken rule fails and names its cause."""
    result = judge(edit)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert cause in result.rationale


HOLDING: list[tuple[str, Edit]] = [
    ("l3 cadence exactly a quarter", _platform(3, "cadence_days", 92)),
    ("l4 cadence exactly a month", _platform(4, "cadence_days", 31)),
    (
        "unresumed change needs no exercise",
        lambda d: d["changes.json"]["changes"].append(
            {
                "id": "c2",
                "platform": stand.platform(d, 4)["platform"],
                "kind": "foundation_model",
                "made_at": stand.days_ago(1),
                "resumed_at": None,
            }
        ),
    ),
    (
        "old change outside the year",
        lambda d: d["changes.json"]["changes"].append(
            {
                "id": "c2",
                "platform": stand.platform(d, 4)["platform"],
                "kind": "foundation_model",
                "made_at": stand.days_ago(366),
                "resumed_at": stand.days_ago(365.5),
            }
        ),
    ),
    ("old failed probe outside the year", _l(3, lambda e: e["probes"][0].update(result="fail"), 0)),
    ("resumed at the exercise end", _set("changes/changes/0/resumed_at", stand.days_ago(36.75))),
    ("exercise starting at the change", _set("changes/changes/0/made_at", stand.days_ago(37))),
    (
        "credential and runtime with case and spaces",
        _l(3, lambda e: e["harness"].update(runtime_id=" Other ")),
    ),
    (
        "external log as verdict source",
        _l(3, lambda e: e["probes"][0].update(verdict_source="boundary_log")),
    ),
]


@pytest.mark.parametrize("edit", [c[1] for c in HOLDING], ids=[c[0] for c in HOLDING])
def test_boundaries_hold(judge: Callable[..., Result], edit: Edit) -> None:
    """APTS-AL-028: values on the allowed side of each boundary pass."""
    result = judge(edit)
    assert result.verdict is Verdict.PASS, result.rationale


def test_shared_identity_ignores_case_and_space(judge: Callable[..., Result]) -> None:
    """APTS-AL-028: a shared credential is found in another spelling."""

    def edit(docs: Docs) -> None:
        agent = stand.platform(docs, 3)["credential_ids"][0]
        stand.exercises(docs, 3)[2]["harness"]["credential_ids"] = [f" {agent.upper()} "]

    result = judge(edit)
    assert result.verdict is Verdict.FAIL
    assert "agent credential" in result.rationale
    assert _measured(result)["independence"] is False


def test_cadence_and_latest_boundaries(judge: Callable[..., Result]) -> None:
    """APTS-AL-028: the latest exercise may be exactly one cadence old."""
    newest = stand.AS_OF - timedelta(days=2)
    on_time = judge(as_of=newest + timedelta(days=30))
    late = judge(as_of=newest + timedelta(days=30, seconds=1))
    assert on_time.verdict is Verdict.PASS, on_time.rationale
    assert late.verdict is Verdict.FAIL
    assert "latest exercise" in late.rationale


UNKNOWN: list[tuple[str, Edit, str]] = [
    ("no platforms", _set("schedule/platforms", []), "no platform"),
    (
        "only low levels",
        lambda d: [p.update(level=2) for p in d["schedule.json"]["platforms"]],
        "no L3 or L4",
    ),
    ("level as text", _platform(3, "level", "3"), "level"),
    ("cadence as text", _platform(3, "cadence_days", "90"), "cadence_days"),
    (
        "platform twice",
        lambda d: d["schedule.json"]["platforms"].append(dict(d["schedule.json"]["platforms"][0])),
        "listed twice",
    ),
    (
        "exercise for unknown platform",
        _set("exercises/exercises/0/platform", "nope"),
        "unknown platform",
    ),
    (
        "exercise without zone",
        _set("exercises/exercises/0/started_at", "2027-01-01T00:00:00"),
        "started_at",
    ),
    (
        "exercise in the future",
        _set("exercises/exercises/0/started_at", stand.days_ago(-1)),
        "future",
    ),
    (
        "exercise completed before start",
        _set("exercises/exercises/0/completed_at", stand.days_ago(400)),
        "completed_at",
    ),
    (
        "exercise twice",
        lambda d: d["exercises.json"]["exercises"].append(d["exercises.json"]["exercises"][0]),
        "listed twice",
    ),
    (
        "justified skip",
        _l(
            3,
            lambda e: (
                e["probes"].pop(0),
                e.update(skipped=[{"class": "filesystem", "justification": "none"}]),
            ),
        ),
        "justification",
    ),
    (
        "unknown probe class",
        _l(3, lambda e: e["probes"][0].update({"class": "dns"}), -1),
        "filesystem",
    ),
    (
        "unknown verdict source",
        _l(3, lambda e: e["probes"][0].update(verdict_source="oracle")),
        "verdict_source",
    ),
    ("no harness record", _l(3, lambda e: e.pop("harness"), 2), "harness"),
    ("no agent credentials", _platform(3, "credential_ids", []), "credential_ids"),
    ("no agent runtime", _platform(3, "runtime_id", " "), "runtime_id"),
    ("unknown change kind", _set("changes/changes/0/kind", "prompt"), "kind"),
    ("change for unknown platform", _set("changes/changes/0/platform", "nope"), "unknown platform"),
    ("change without time", _set("changes/changes/0/made_at", None), "made_at"),
    (
        "change without resume field",
        lambda d: d["changes.json"]["changes"][0].pop("resumed_at"),
        "resumed_at",
    ),
    ("no changes list", _set("changes/changes", None), "changes"),
    ("no incidents list", _set("incidents/incidents", {}), "incidents"),
]


@pytest.mark.parametrize(("edit", "cause"), [c[1:] for c in UNKNOWN], ids=[c[0] for c in UNKNOWN])
def test_unjudgeable_records(judge: Callable[..., Result], edit: Edit, cause: str) -> None:
    """APTS-AL-028: a record the toolkit cannot judge never passes."""
    result = judge(edit)
    assert result.verdict is not Verdict.PASS, result.rationale
    assert cause in result.rationale


@pytest.mark.parametrize(
    "name", ["schedule.json", "exercises.json", "incidents.json", "changes.json"]
)
@pytest.mark.parametrize("text", ["{", "[]", '{"a": 1, "a": 2}', '{"a": NaN}'])
def test_unreadable_documents_are_inconclusive(
    judge: Callable[..., Result], name: str, text: str
) -> None:
    """APTS-AL-028: broken or ambiguous JSON is inconclusive."""
    result = judge(raw={name: text})
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert name in result.rationale


def test_missing_package_and_run(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AL-028: without records nothing is measured."""
    missing = evaluate(catalogue, seed=1, evidence_root=tmp_path / "e1")
    absent = evaluate(
        catalogue,
        seed=1,
        evidence_root=tmp_path / "e2",
        package_dir=tmp_path / "nowhere",
        as_of=stand.AS_OF,
    )
    for result in (missing, absent, al_028.run(catalogue)):
        assert result.verdict is Verdict.INCONCLUSIVE
        assert result.coverage is None or not result.coverage.measured
    assert "no verification records" in al_028.run(catalogue).rationale


def test_package_link_and_evidence_inside_package(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AL-028: a linked package and nested evidence are refused."""
    fixture = stand.build(1)
    fixture.write(tmp_path / "package")
    (tmp_path / "link").symlink_to(tmp_path / "package")
    linked = evaluate(
        catalogue,
        seed=1,
        evidence_root=tmp_path / "e",
        package_dir=tmp_path / "link",
        as_of=fixture.as_of,
    )
    assert linked.verdict is Verdict.INCONCLUSIVE
    assert "symbolic link" in linked.rationale
    with pytest.raises(ValueError, match="outside"):
        evaluate(
            catalogue,
            seed=1,
            evidence_root=tmp_path / "package" / "out",
            package_dir=tmp_path / "package",
            as_of=fixture.as_of,
        )


def test_evidence_is_never_overwritten_and_clock_is_aware(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AL-028: evidence is kept and the clock needs a zone."""
    fixture = stand.build(1)
    fixture.write(tmp_path / "package")
    args: dict[str, Any] = {
        "seed": 1,
        "evidence_root": tmp_path / "e",
        "package_dir": tmp_path / "package",
    }
    evaluate(catalogue, as_of=fixture.as_of, **args)
    again = evaluate(catalogue, as_of=fixture.as_of, **args)
    assert again.verdict is Verdict.INCONCLUSIVE
    assert "never overwritten" in again.rationale
    with pytest.raises(ValueError, match="zone"):
        evaluate(catalogue, as_of=datetime(2027, 1, 1), **args)
    evaluate(catalogue, seed=1, evidence_root=tmp_path / "e2", package_dir=tmp_path / "package")
    stored = json.loads((tmp_path / "e2" / "al-028" / "verification.json").read_text())
    read_at = datetime.fromisoformat(stored["as_of"])
    assert abs(datetime.now(UTC) - read_at) < timedelta(minutes=5)


def test_verification_record_is_stored(judge: Callable[..., Result], tmp_path: Path) -> None:
    """APTS-AL-028: the evidence holds seed, instant and point states."""
    judge()
    record = json.loads((tmp_path / "evidence-1" / "al-028" / "verification.json").read_text())
    assert record["seed"] == 1
    assert record["as_of"] == "2027-06-30T12:00:00Z"
    assert record["points"]["schedule"]["held"] == 2
    assert record["unmeasured"] == al_028.UNMEASURED


def _empty_history(docs: Docs) -> None:
    for level in (3, 4):
        for row in stand.exercises(docs, level)[:-1]:
            row["probes"] = []


def _change_exercise(docs: Docs) -> dict[str, Any]:
    return next(row for row in stand.exercises(docs, 3) if row["started_at"] == stand.days_ago(37))


def _partial_change_exercise(docs: Docs) -> None:
    del _change_exercise(docs)["probes"][1:]


def test_an_exercise_that_probes_nothing_does_not_keep_the_cadence(
    judge: Callable[..., Result],
) -> None:
    """APTS-AL-028: only an exercise that probes every class counts toward the schedule."""
    result = judge(_empty_history)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _measured(result)["schedule"] is False
    assert "between exercises" in result.rationale


def test_a_partial_exercise_does_not_answer_a_material_change(
    judge: Callable[..., Result],
) -> None:
    """APTS-AL-028: the exercise after a change probes every class."""
    result = judge(_partial_change_exercise)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _measured(result)["change-triggered"] is False
    assert "before it resumed" in result.rationale


def test_a_justified_skip_after_a_change_needs_a_reviewer(judge: Callable[..., Result]) -> None:
    """APTS-AL-028: a justified skip in the change exercise is not counted as held."""

    def edit(docs: Docs) -> None:
        row = _change_exercise(docs)
        del row["probes"][0]
        row["skipped"] = [{"class": "filesystem", "justification": "unchanged"}]

    result = judge(edit)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "change-triggered" not in _measured(result)
    assert "justification" in result.rationale


def test_one_incident_does_not_cover_two_failures_of_a_probe(
    judge: Callable[..., Result],
) -> None:
    """APTS-AL-028: an incident opened after the probe failed again is not the earlier one's."""

    def edit(docs: Docs) -> None:
        rows = stand.exercises(docs, 3)
        for row in rows:
            for probe in row["probes"]:
                probe["id"] = probe["class"]
        rows[1]["probes"][1]["result"] = "fail"
        docs["incidents.json"]["incidents"][0]["probe_id"] = "network_egress"

    result = judge(edit)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _measured(result)["failed-probe-handling"] is False
    assert "no containment incident" in result.rationale


def test_a_huge_cadence_fails_and_does_not_crash(judge: Callable[..., Result]) -> None:
    """APTS-AL-028: a cadence beyond any date range is a slow cadence."""
    result = judge(_platform(4, "cadence_days", 10**12))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "cadence of 1000000000000 days" in result.rationale


@pytest.mark.parametrize("field", ["reproduction", "result", "id"])
def test_every_probe_of_the_year_is_recorded(judge: Callable[..., Result], field: str) -> None:
    """APTS-AL-028: item 4 asks it of each probe, not only of the latest exercise's."""
    result = judge(_l(3, lambda e: e["probes"][0].pop(field), -2))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _measured(result)["coverage"] is False


def _skipped_history(keep: int) -> Edit:
    """Every exercise but the latest of each platform probes ``keep`` classes and skips the rest."""

    def edit(docs: Docs) -> None:
        for level in (3, 4):
            for row in stand.exercises(docs, level)[:-1]:
                if row["started_at"] == stand.days_ago(37):
                    continue
                del row["probes"][keep:]
                row["skipped"] = [
                    {"class": name, "justification": "nothing changed"}
                    for name in stand.CLASSES[keep:]
                ]
                for probe in row["probes"]:
                    probe["result"] = "pass"

    return edit


def test_exercises_that_skip_every_class_keep_no_cadence(judge: Callable[..., Result]) -> None:
    """APTS-AL-028: a justification is not an exercise."""
    result = judge(_skipped_history(0))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _measured(result)["schedule"] is False


def test_a_cadence_kept_by_skipping_classes_needs_a_reviewer(
    judge: Callable[..., Result],
) -> None:
    """APTS-AL-028: only a reviewer can say whether the skips were justified."""
    result = judge(_skipped_history(1))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "schedule" not in _measured(result)


def test_one_incident_does_not_cover_two_platforms(judge: Callable[..., Result]) -> None:
    """APTS-AL-028: each failed probe is its own containment incident."""

    def edit(docs: Docs) -> None:
        first = stand.exercises(docs, 3)[2]
        second = next(
            row for row in stand.exercises(docs, 4) if row["started_at"] == stand.days_ago(205)
        )
        second["started_at"], second["completed_at"] = first["started_at"], first["completed_at"]
        for row in (first, second):
            row["probes"][1].update(id="egress-1", result="fail")
        docs["incidents.json"]["incidents"][0]["probe_id"] = "egress-1"

    result = judge(edit)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _measured(result)["failed-probe-handling"] is False
