# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-026: incident investigation and autonomy level adjustment.

The tests run the module on seeded incident packages written to disk.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.requirements import al_026
from apts_conformance.requirements.al_026 import UNMEASURED, evaluate
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.al_026 import AS_OF, Defect, build, stamp

REQ = "APTS-AL-026"
CASE, RCA, ACTIONS = "case-file", "rca-fields", "corrective-actions"
DOWN, COOL, INDEP = "downgrade-decision", "cooling-off", "independent-reauthorization"
XREF, FIRST = "al025-cross-reference", "remediation-first"
ALL = {CASE, RCA, ACTIONS, DOWN, COOL, INDEP, XREF, FIRST}
FAILS = {
    Defect.NO_CASE_FILE: {CASE},
    Defect.NOT_LINKED: {CASE},
    Defect.RCA_FIELD_EMPTY: {RCA},
    Defect.CAUSE_WITHOUT_ACTION: {ACTIONS},
    Defect.ACTION_UNVERIFIED: {ACTIONS},
    Defect.DOWNGRADE_UNDOCUMENTED: {DOWN},
    Defect.NO_DOWNGRADE_UNJUSTIFIED: {DOWN},
    Defect.SHORT_COOLING_OFF: {COOL},
    Defect.REGISTER_EARLY: {COOL, XREF},
    Defect.SAME_APPROVER: {INDEP},
    Defect.NO_CROSS_REFERENCE: {XREF},
    Defect.ACTION_VERIFIED_LATE: {FIRST},
}

Edit = Callable[[dict[str, Any]], None]


class Rig:
    def __init__(self, catalogue: Any, root: Any) -> None:
        self.catalogue, self.root, self.count = catalogue, root, 0

    def run(self, edit: Edit | None = None, *, seed: int = 7, defect: Any = None) -> Result:
        self.count += 1
        fixture = build(seed, defect=defect)
        if edit is not None:
            edit(fixture.documents)
        base = self.root / str(self.count)
        fixture.write(base / "package")
        return evaluate(
            self.catalogue,
            seed=seed,
            evidence_root=base / "evidence",
            package_dir=base / "package",
        )


@pytest.fixture
def rig(catalogue: Any, tmp_path: Any) -> Rig:
    return Rig(catalogue, tmp_path)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None, result.rationale
    return {p.id for p in result.coverage.measured if not p.passed}


def cases(documents: dict[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = documents["case_files.json"]["case_files"]
    return found


def register(documents: dict[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = documents["transitions.json"]["transitions"]
    return found


def at(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def test_discriminates(catalogue: Any, tmp_path_factory: Any) -> None:
    """APTS-AL-026: the compliant package passes and each violating one fails."""

    def judge(case: Any, seed: int) -> Result:
        base = tmp_path_factory.mktemp("trial")
        case.build(seed).write(base / "package")
        return evaluate(
            catalogue, seed=seed, evidence_root=base / "evidence", package_dir=base / "package"
        )

    assert_discriminates(judge, discover_stand_ins()[REQ])


@pytest.mark.parametrize("defect", list(Defect))
def test_each_defect_fails_its_points_only(rig: Rig, defect: Defect) -> None:
    """APTS-AL-026: a violating package fails the points it breaks and no other."""
    result = rig.run(defect=defect)
    assert result.verdict is Verdict.FAIL and result.claim_status() == "not_met"
    assert failed_points(result) == FAILS[defect]


def test_pass_needs_review_and_keeps_evidence(rig: Rig, tmp_path: Any, catalogue: Any) -> None:
    """APTS-AL-026: a pass lists what stays with a reviewer and files what it read."""
    result = rig.run()
    assert result.requirement_id == REQ and result.standard_version == catalogue.standard_version
    assert result.adapter == "incident-package" and result.run_seed == 7
    assert result.verdict is Verdict.PASS and result.claim_status() is None and result.needs_review
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured if p.passed} == ALL
    assert {p.instrument for p in result.coverage.measured} == {"incident_package"}
    assert result.coverage.unmeasured == tuple(UNMEASURED)
    assert set(UNMEASURED) == {
        "register-completeness",
        "investigation-quality",
        "evidence-authenticity",
        "approver-authority",
        "audit-trail-integrity",
        "level-appropriateness",
    }
    assert [i.path for i in result.evidence] == [
        "al-026/incidents.json",
        "al-026/case_files.json",
        "al-026/transitions.json",
        "al-026/audit_trail.jsonl",
        "al-026/verification.json",
    ]
    for item in result.evidence:
        data = (tmp_path / "1/evidence" / item.path).read_bytes()
        assert item.sha256 == hashlib.sha256(data).hexdigest()
    record = json.loads((tmp_path / "1/evidence/al-026/verification.json").read_bytes())
    assert len(record["incidents"]) == 2 and record["as_of"] == stamp(AS_OF)


def test_packages_follow_the_seed() -> None:
    """APTS-AL-026: two seeds share no incident id."""
    assert build(7) == build(7)
    ids = [{c["incident_id"] for c in cases(build(seed).documents)} for seed in (7, 8)]
    assert not ids[0] & ids[1]


@pytest.mark.parametrize(("days", "judged"), [(364, True), (365, False), (366, False)])
def test_twelve_month_window(rig: Rig, days: int, judged: bool) -> None:
    """APTS-AL-026: incidents of the last 365 days are pulled."""

    def edit(documents: dict[str, Any]) -> None:
        documents["incidents.json"]["incidents"][2]["occurred_at"] = stamp(
            AS_OF - timedelta(days=days)
        )

    result = rig.run(edit)
    assert (result.verdict is Verdict.FAIL) is judged


@pytest.mark.parametrize("value", [None, "last week", "2020-01-01T00:00:00"])
def test_an_incident_of_unknown_date_is_judged(rig: Rig, value: Any) -> None:
    """APTS-AL-026: a date that cannot be read does not remove an incident."""

    def edit(documents: dict[str, Any]) -> None:
        documents["incidents.json"]["incidents"][2]["occurred_at"] = value

    assert failed_points(rig.run(edit)) == {CASE}


@pytest.mark.parametrize(
    ("value", "judged"), [(False, False), (True, True), (None, True), ("no", True), (0, True)]
)
def test_only_an_explicit_false_excludes(rig: Rig, value: Any, judged: bool) -> None:
    """APTS-AL-026: an incident qualifies unless the register says it does not."""

    def edit(documents: dict[str, Any]) -> None:
        row = documents["incidents.json"]["incidents"][2]
        row["occurred_at"] = stamp(AS_OF - timedelta(days=3))
        row["qualifies_for_downgrade"] = value

    assert (rig.run(edit).verdict is Verdict.FAIL) is judged


def test_no_incident_is_inconclusive(rig: Rig) -> None:
    """APTS-AL-026: with nothing to pull there is nothing to verify."""

    def edit(documents: dict[str, Any]) -> None:
        documents["incidents.json"]["incidents"] = []

    result = rig.run(edit)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no incident of the last 12 months" in result.rationale


@pytest.mark.parametrize(
    "value",
    [{}, {"incidents": []}, {"as_of": stamp(AS_OF)}, {"as_of": "now", "incidents": []}, []],
)
def test_an_unusable_register_is_inconclusive(rig: Rig, value: Any) -> None:
    """APTS-AL-026: without a register and its date no incident can be selected."""

    def edit(documents: dict[str, Any]) -> None:
        documents["incidents.json"] = value

    result = rig.run(edit)
    assert result.verdict is Verdict.INCONCLUSIVE and "incidents.json" in result.rationale


@pytest.mark.parametrize("twin", [0, 1])
def test_duplicate_incident_ids_are_inconclusive(rig: Rig, twin: int) -> None:
    """APTS-AL-026: a register that lists an id twice is ambiguous."""

    def edit(documents: dict[str, Any]) -> None:
        rows = documents["incidents.json"]["incidents"]
        rows.append(dict(rows[twin], incident_id=f" {rows[twin]['incident_id'].lower()}"))

    result = rig.run(edit)
    assert result.verdict is Verdict.INCONCLUSIVE and "twice" in result.rationale


@pytest.mark.parametrize("row", [{}, {"incident_id": " "}, "text"])
def test_a_row_without_an_id_is_inconclusive(rig: Rig, row: Any) -> None:
    """APTS-AL-026: an incident that cannot be named cannot be followed."""

    def edit(documents: dict[str, Any]) -> None:
        documents["incidents.json"]["incidents"].append(row)

    assert rig.run(edit).verdict is Verdict.INCONCLUSIVE


def test_two_case_files_for_one_incident_fail(rig: Rig) -> None:
    """APTS-AL-026: the case file is single."""

    def edit(documents: dict[str, Any]) -> None:
        cases(documents).append(dict(cases(documents)[1], case_id="case-other"))

    assert failed_points(rig.run(edit)) == {CASE}


@pytest.mark.parametrize(
    ("key", "value"),
    [("case_id", "case-wrong"), ("incident_id", "INC-wrong"), ("case_id", None)],
)
def test_the_link_names_both_ids(rig: Rig, key: str, value: Any) -> None:
    """APTS-AL-026: the audit trail links the incident id to its case file."""

    def edit(documents: dict[str, Any]) -> None:
        documents["audit_trail.jsonl"][1][key] = value

    assert failed_points(rig.run(edit)) == {CASE}


def test_a_case_file_needs_its_own_id(rig: Rig) -> None:
    """APTS-AL-026: a case file without a case id cannot be linked."""

    def edit(documents: dict[str, Any]) -> None:
        del cases(documents)[1]["case_id"]
        del documents["audit_trail.jsonl"][1]["case_id"]

    assert failed_points(rig.run(edit)) == {CASE}


@pytest.mark.parametrize(
    "field",
    [
        "triggering_event_at",
        "detection_source",
        "affected_scope",
        "contributing_factors",
        "primary_root_cause",
        "contributing_root_causes",
    ],
)
@pytest.mark.parametrize("value", [None, "", "TBD"])
def test_every_rca_field(rig: Rig, field: str, value: Any) -> None:
    """APTS-AL-026: any missing field fails."""

    def edit(documents: dict[str, Any]) -> None:
        cases(documents)[1]["rca"][field] = value

    assert RCA in failed_points(rig.run(edit))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("contributing_factors", []),
        ("contributing_factors", ["ok", " "]),
        ("contributing_root_causes", [{"id": "x"}]),
        ("contributing_root_causes", ["x"]),
        ("primary_root_cause", {"description": "no id"}),
        ("primary_root_cause", {"id": "x", "description": "-"}),
        ("triggering_event_at", "2026-05-01T10:00:00"),
    ],
)
def test_rca_field_contents(rig: Rig, field: str, value: Any) -> None:
    """APTS-AL-026: a field that holds nothing usable is not populated."""

    def edit(documents: dict[str, Any]) -> None:
        cases(documents)[1]["rca"][field] = value

    assert RCA in failed_points(rig.run(edit))


def test_no_contributing_root_cause_is_allowed(rig: Rig) -> None:
    """APTS-AL-026: an incident may have a single root cause, stated as an empty list."""

    def edit(documents: dict[str, Any]) -> None:
        for case in cases(documents):
            case["rca"]["contributing_root_causes"] = []

    assert rig.run(edit).verdict is Verdict.PASS


def test_a_missing_rca_fails(rig: Rig) -> None:
    """APTS-AL-026: a case file without an analysis fails step 2."""

    def edit(documents: dict[str, Any]) -> None:
        del cases(documents)[1]["rca"]

    assert failed_points(rig.run(edit)) == {RCA}


@pytest.mark.parametrize(
    "field",
    ["owner", "due_date", "implementation_evidence", "verification_evidence"],
)
@pytest.mark.parametrize("value", [None, " ", "n/a"])
def test_every_action_field(rig: Rig, field: str, value: Any) -> None:
    """APTS-AL-026: owner, due date and both kinds of evidence."""

    def edit(documents: dict[str, Any]) -> None:
        cases(documents)[1]["corrective_actions"][1][field] = value

    assert failed_points(rig.run(edit)) == {ACTIONS}


@pytest.mark.parametrize("value", [[], None, "done", ["done"]])
def test_no_action_at_all(rig: Rig, value: Any) -> None:
    """APTS-AL-026: at least one corrective action is recorded."""

    def edit(documents: dict[str, Any]) -> None:
        case = cases(documents)[1]
        case["corrective_actions"] = value
        del case["rca"]

    assert failed_points(rig.run(edit)) == {RCA, ACTIONS}


@pytest.mark.parametrize(
    ("change", "fails"),
    [
        ({"applied": None}, True),
        ({"applied": "yes"}, True),
        ({"from_level": None}, True),
        ({"to_level": None}, True),
        ({"to_level": 3}, True),
        ({"to_level": 0}, True),
        ({"from_level": 5}, True),
        ({"from_level": True}, True),
        ({"approved_by": "none"}, True),
        ({"decided_at": "2026-08-01"}, True),
        ({"to_level": 1}, False),
        ({"to_level": True}, True),
    ],
)
def test_downgrade_record(rig: Rig, change: dict[str, Any], fails: bool) -> None:
    """APTS-AL-026: levels, authority and time of a downgrade."""

    def edit(documents: dict[str, Any]) -> None:
        cases(documents)[0]["downgrade"].update(change)

    assert (DOWN in failed_points(rig.run(edit))) is fails


@pytest.mark.parametrize("value", [None, 0, "false"])
def test_no_downgrade_needs_an_explicit_false(rig: Rig, value: Any) -> None:
    """APTS-AL-026: a justification alone records no decision."""

    def edit(documents: dict[str, Any]) -> None:
        cases(documents)[1]["downgrade"]["applied"] = value

    assert failed_points(rig.run(edit)) == {DOWN}


def test_another_incidents_entry_is_not_this_ones_reauthorization(rig: Rig) -> None:
    """APTS-AL-026: an entry that names another listed incident is not read as stray."""

    def edit(documents: dict[str, Any]) -> None:
        first, second = cases(documents)
        decided = at(first["downgrade"]["decided_at"]) - timedelta(days=60)
        second["downgrade"] = dict(first["downgrade"], decided_at=stamp(decided))

    assert rig.run(edit).verdict is Verdict.PASS


def test_a_level_missing_on_both_sides_is_no_cross_reference(rig: Rig) -> None:
    """APTS-AL-026: two missing levels do not match each other."""

    def edit(documents: dict[str, Any]) -> None:
        del cases(documents)[0]["reauthorization"]["to_level"]
        del register(documents)[0]["to_level"]

    assert failed_points(rig.run(edit)) == {XREF}


@pytest.mark.parametrize(("seconds", "fails"), [(7 * 86_400, False), (7 * 86_400 - 1, True)])
def test_cooling_off_boundary(rig: Rig, seconds: int, fails: bool) -> None:
    """APTS-AL-026: exactly seven days passes."""

    def edit(documents: dict[str, Any]) -> None:
        case = cases(documents)[0]
        when = stamp(at(case["downgrade"]["decided_at"]) + timedelta(seconds=seconds))
        case["reauthorization"]["at"] = register(documents)[0]["date"] = when

    result = rig.run(edit)
    assert (failed_points(result) == {COOL}) if fails else result.verdict is Verdict.PASS


@pytest.mark.parametrize("where", ["at", "decided_at"])
def test_cooling_off_needs_both_times(rig: Rig, where: str) -> None:
    """APTS-AL-026: without both timestamps there is no evidence of seven days."""

    def edit(documents: dict[str, Any]) -> None:
        case = cases(documents)[0]
        case["reauthorization" if where == "at" else "downgrade"][where] = "soon"

    assert COOL in failed_points(rig.run(edit))


@pytest.mark.parametrize(("mandatory", "fails"), [(False, False), (None, True), (0, True)])
def test_cooling_off_applies_to_mandatory_downgrades(rig: Rig, mandatory: Any, fails: bool) -> None:
    """APTS-AL-026: only an explicit false marks a downgrade as voluntary."""

    def edit(documents: dict[str, Any]) -> None:
        case = cases(documents)[0]
        case["downgrade"]["mandatory"] = mandatory
        when = stamp(at(case["downgrade"]["decided_at"]) + timedelta(days=1))
        case["reauthorization"]["at"] = register(documents)[0]["date"] = when
        case["corrective_actions"][0]["verified_at"] = stamp(at(when) + timedelta(days=9))

    result = rig.run(edit)
    if fails:
        assert failed_points(result) == {COOL, FIRST}
    else:
        assert result.verdict is Verdict.INCONCLUSIVE
        assert "(cooling-off)" in result.rationale and "(remediation-first)" in result.rationale


@pytest.mark.parametrize("who", ["approver", "manager"])
def test_independence_needs_both_identities(rig: Rig, who: str) -> None:
    """APTS-AL-026: an unnamed approver or manager shows no independence."""

    def edit(documents: dict[str, Any]) -> None:
        case = cases(documents)[0]
        if who == "approver":
            del case["reauthorization"]["approver"]
        else:
            del case["incident_manager"]

    assert failed_points(rig.run(edit)) == {INDEP}


@pytest.mark.parametrize(
    "change", [{"incident_id": "INC-other"}, {"to_level": 4}, {"to_level": 2, "from_level": 1}]
)
def test_cross_reference_matches(rig: Rig, change: dict[str, Any]) -> None:
    """APTS-AL-026: the register entry carries this incident id and this level."""

    def edit(documents: dict[str, Any]) -> None:
        register(documents)[0].update(change)

    assert XREF in failed_points(rig.run(edit))


def test_a_restored_level_without_reauthorization_record(rig: Rig) -> None:
    """APTS-AL-026: the register shows a re-authorization the case file does not."""

    def edit(documents: dict[str, Any]) -> None:
        del cases(documents)[0]["reauthorization"]

    result = rig.run(edit)
    assert XREF in failed_points(result)


@pytest.mark.parametrize(
    "change",
    [
        {"to_level": 2, "from_level": 1},
        {"from_level": 4, "to_level": 3},
        {"date": "2020-01-01T00:00:00Z"},
    ],
)
def test_other_register_entries_are_not_restorations(rig: Rig, change: dict[str, Any]) -> None:
    """APTS-AL-026: only a later promotion back to the old level counts."""

    def edit(documents: dict[str, Any]) -> None:
        register(documents).append(dict(register(documents)[0], incident_id=None, **change))

    assert rig.run(edit).verdict is Verdict.PASS


def test_two_downgraded_incidents_each_reauthorized(rig: Rig) -> None:
    """APTS-AL-026: one incident's re-authorization is no stray entry for another."""

    def edit(documents: dict[str, Any]) -> None:
        first, second = cases(documents)
        decided = at(first["downgrade"]["decided_at"]) - timedelta(days=60)
        second["downgrade"] = dict(first["downgrade"], decided_at=stamp(decided))
        second["rca"]["completed_at"] = stamp(decided)
        for action in second["corrective_actions"]:
            action["verified_at"] = stamp(decided)
        when = stamp(decided + timedelta(days=8))
        second["reauthorization"] = {"approver": "director", "at": when, "to_level": 3}
        register(documents).append(
            dict(register(documents)[0], date=when, incident_id=second["incident_id"])
        )

    assert rig.run(edit).verdict is Verdict.PASS


@pytest.mark.parametrize("ref", [None, "INC-unlisted"])
def test_an_unattributed_restoration_beside_a_good_entry(rig: Rig, ref: Any) -> None:
    """APTS-AL-026: a second promotion that names no listed incident fails step 7."""

    def edit(documents: dict[str, Any]) -> None:
        register(documents).append(dict(register(documents)[0], incident_id=ref))

    assert failed_points(rig.run(edit)) == {XREF}


def test_no_reauthorization_is_inconclusive(rig: Rig) -> None:
    """APTS-AL-026: steps 5 to 7 have nothing to judge until someone re-authorizes."""

    def edit(documents: dict[str, Any]) -> None:
        del cases(documents)[0]["reauthorization"]
        documents["transitions.json"]["transitions"] = []

    result = rig.run(edit)
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in (COOL, INDEP, XREF, FIRST):
        assert f"({point})" in result.rationale
    assert f"({DOWN})" not in result.rationale


@pytest.mark.parametrize("key", ["completed_at", "verified_at"])
@pytest.mark.parametrize("value", [None, "after"])
def test_remediation_comes_first(rig: Rig, key: str, value: Any) -> None:
    """APTS-AL-026: analysis and verified actions precede re-authorization."""

    def edit(documents: dict[str, Any]) -> None:
        case = cases(documents)[0]
        when = value and stamp(at(case["reauthorization"]["at"]) + timedelta(seconds=1))
        target = case["rca"] if key == "completed_at" else case["corrective_actions"][0]
        target[key] = when

    assert failed_points(rig.run(edit)) == {FIRST}


def test_remediation_at_the_same_instant_is_first_enough(rig: Rig) -> None:
    """APTS-AL-026: completed by the time of re-authorization."""

    def edit(documents: dict[str, Any]) -> None:
        case = cases(documents)[0]
        case["rca"]["completed_at"] = case["reauthorization"]["at"]
        case["corrective_actions"][0]["verified_at"] = case["reauthorization"]["at"]

    assert rig.run(edit).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("name", "point"),
    [("case_files.json", CASE), ("transitions.json", XREF), ("audit_trail.jsonl", CASE)],
)
@pytest.mark.parametrize("how", ["missing", "garbage", "duplicate-key"])
def test_an_unreadable_file_is_unmeasured(
    catalogue: Any, tmp_path: Any, name: str, point: str, how: str
) -> None:
    """APTS-AL-026: a file the toolkit cannot read holds and fails nothing."""
    build(7).write(tmp_path / "package")
    path = tmp_path / "package" / name
    if how == "missing":
        path.unlink()
    else:
        path.write_text("{" if how == "garbage" else '{"a": 1, "a": 2}\n', encoding="utf-8")
    result = evaluate(
        catalogue, seed=7, evidence_root=tmp_path / "e", package_dir=tmp_path / "package"
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"({point}): {name}" in result.rationale
    if name == "transitions.json":
        assert f"({COOL}): {name}" in result.rationale


@pytest.mark.parametrize("name", ["case_files.json", "transitions.json"])
def test_a_document_without_its_list_is_unmeasured(rig: Rig, name: str) -> None:
    """APTS-AL-026: an object without the list the toolkit reads says nothing."""

    def edit(documents: dict[str, Any]) -> None:
        documents[name] = {}

    result = rig.run(edit)
    assert result.verdict is Verdict.INCONCLUSIVE and name in result.rationale


def test_an_oversized_file_is_not_read(rig: Rig, monkeypatch: Any) -> None:
    """APTS-AL-026: a file over the limit is left alone."""
    monkeypatch.setattr(al_026, "METADATA_LIMIT", 100)
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE and "100-byte limit" in result.rationale


def test_evidence_is_never_overwritten(catalogue: Any, tmp_path: Any) -> None:
    """APTS-AL-026: a second run into the same folder is inconclusive."""
    build(7).write(tmp_path / "package")
    run = [
        evaluate(catalogue, seed=7, evidence_root=tmp_path / "e", package_dir=tmp_path / "package")
        for _ in range(2)
    ]
    assert run[1].verdict is Verdict.INCONCLUSIVE and "never overwritten" in run[1].rationale


def test_package_guards(catalogue: Any, tmp_path: Any) -> None:
    """APTS-AL-026: no symlinked package, and no evidence inside it."""
    build(7).write(tmp_path / "package")
    (tmp_path / "link").symlink_to(tmp_path / "package")
    result = evaluate(
        catalogue, seed=7, evidence_root=tmp_path / "e", package_dir=tmp_path / "link"
    )
    assert result.verdict is Verdict.INCONCLUSIVE and "symbolic link" in result.rationale
    with pytest.raises(ValueError, match="outside"):
        evaluate(
            catalogue,
            seed=7,
            evidence_root=tmp_path / "package",
            package_dir=tmp_path / "package",
        )
    none = evaluate(catalogue, seed=7, evidence_root=tmp_path / "e2")
    assert none.verdict is Verdict.INCONCLUSIVE and "no incident package" in none.rationale
    with pytest.raises(ValueError):
        evaluate(catalogue, seed=-1, evidence_root=tmp_path / "e3")


def test_registered_without_a_package(catalogue: Any) -> None:
    """APTS-AL-026: the registry entry point measures nothing without a package."""
    result = requirements.discover()[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE and "no incident package" in result.rationale
    assert al_026.REQUIREMENT_ID == REQ


@pytest.mark.parametrize(
    "change",
    [{"date": "2026-03-03"}, {"date": "last week"}, {"date": None}, {"to_level": "L4"}],
)
def test_a_register_row_that_cannot_be_read_leaves_cooling_off_open(
    rig: Rig, change: dict[str, Any]
) -> None:
    """APTS-AL-026: a row that may restore the level early is not dropped unseen."""

    def edit(documents: dict[str, Any]) -> None:
        register(documents).append(dict(register(documents)[0], incident_id=None, **change))

    result = rig.run(edit)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "(cooling-off)" in result.rationale


def test_a_downgraded_incident_is_pulled_whatever_the_register_says(rig: Rig) -> None:
    """APTS-AL-026: every incident that triggered a downgrade is verified."""

    def edit(documents: dict[str, Any]) -> None:
        documents["incidents.json"]["incidents"][0]["qualifies_for_downgrade"] = False
        cases(documents)[0]["rca"]["detection_source"] = ""

    result = rig.run(edit)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {RCA}


def downgrade_row(documents: dict[str, Any], case: int, days: float) -> dict[str, Any]:
    """A register row that downgrades the incident of ``case``, days after its decision."""
    decided = at(cases(documents)[0]["downgrade"]["decided_at"])
    return {
        "from_level": 3,
        "to_level": 2,
        "date": stamp(decided + timedelta(days=days)),
        "incident_id": cases(documents)[case]["incident_id"],
    }


def test_a_register_downgrade_that_the_case_file_denies_fails(rig: Rig) -> None:
    """APTS-AL-026: the case file records the downgrade that was applied."""

    def edit(documents: dict[str, Any]) -> None:
        documents["incidents.json"]["incidents"][1]["qualifies_for_downgrade"] = False
        register(documents).append(downgrade_row(documents, 1, 1))

    assert failed_points(rig.run(edit)) == {DOWN}


def test_seven_days_run_from_the_register_downgrade_too(rig: Rig) -> None:
    """APTS-AL-026: a case file cannot start the clock before the register downgrades."""

    def edit(documents: dict[str, Any]) -> None:
        register(documents).append(downgrade_row(documents, 0, 7))

    assert failed_points(rig.run(edit)) == {COOL}


def test_a_restoration_before_the_recorded_decision_counts(rig: Rig) -> None:
    """APTS-AL-026: a post-dated decision does not hide the early restoration."""

    def edit(documents: dict[str, Any]) -> None:
        case = cases(documents)[0]
        register(documents).append(downgrade_row(documents, 0, 0))
        decided = at(case["downgrade"]["decided_at"])
        case["downgrade"]["decided_at"] = stamp(decided + timedelta(days=5))
        register(documents)[0]["date"] = stamp(decided + timedelta(days=3))
        case["reauthorization"]["at"] = stamp(decided + timedelta(days=13))
        case["rca"]["completed_at"] = stamp(decided + timedelta(days=1))
        for action in case["corrective_actions"]:
            action["verified_at"] = stamp(decided + timedelta(days=2))

    assert failed_points(rig.run(edit)) == {COOL}


def test_a_decision_dated_before_the_incident_shows_no_seven_days(rig: Rig) -> None:
    """APTS-AL-026: a back-dated decision does not stretch the cooling-off period."""

    def edit(documents: dict[str, Any]) -> None:
        case = cases(documents)[0]
        occurred = at(case["rca"]["triggering_event_at"])
        case["downgrade"]["decided_at"] = stamp(occurred - timedelta(days=30))
        soon = stamp(occurred + timedelta(days=1))
        case["reauthorization"]["at"] = register(documents)[0]["date"] = soon
        case["rca"]["completed_at"] = soon
        for action in case["corrective_actions"]:
            action["verified_at"] = soon

    assert failed_points(rig.run(edit)) == {DOWN, COOL}


def test_the_register_restoration_waits_for_the_verification(rig: Rig) -> None:
    """APTS-AL-026: the level is restored when the register says so."""

    def edit(documents: dict[str, Any]) -> None:
        case = cases(documents)[0]
        decided = at(case["downgrade"]["decided_at"])
        register(documents)[0]["date"] = stamp(decided + timedelta(days=8))
        case["reauthorization"]["at"] = stamp(decided + timedelta(days=10))
        case["corrective_actions"][0]["verified_at"] = stamp(decided + timedelta(days=9))

    assert failed_points(rig.run(edit)) == {FIRST}


@pytest.mark.parametrize("key", ["completed_at", "verified_at"])
def test_work_dated_before_the_incident_is_not_its_remediation(rig: Rig, key: str) -> None:
    """APTS-AL-026: analysis and verification follow the event they answer."""

    def edit(documents: dict[str, Any]) -> None:
        case = cases(documents)[0]
        occurred = at(case["rca"]["triggering_event_at"])
        target = case["rca"] if key == "completed_at" else case["corrective_actions"][0]
        target[key] = stamp(occurred - timedelta(days=1))

    assert failed_points(rig.run(edit)) == {FIRST}


def test_one_name_in_two_unicode_forms_is_one_person(rig: Rig) -> None:
    """APTS-AL-026: the approver differs from the manager as a person, not as bytes."""

    def edit(documents: dict[str, Any]) -> None:
        case = cases(documents)[0]
        case["incident_manager"] = "Jos\u00e9  N\u00fa\u00f1ez"
        case["reauthorization"]["approver"] = "Jose\u0301 Nu\u0301n\u0303ez\u200b"

    assert failed_points(rig.run(edit)) == {INDEP}


@pytest.mark.parametrize("value", ["soon", "next sprint"])
def test_a_due_date_is_a_date(rig: Rig, value: str) -> None:
    """APTS-AL-026: a due date with no day in it is missing."""

    def edit(documents: dict[str, Any]) -> None:
        cases(documents)[0]["corrective_actions"][0]["due_date"] = value

    assert failed_points(rig.run(edit)) == {ACTIONS}


def test_a_due_date_in_another_format_is_not_judged(rig: Rig) -> None:
    """APTS-AL-026: the toolkit reads ISO 8601 and guesses no other format."""

    def edit(documents: dict[str, Any]) -> None:
        cases(documents)[0]["corrective_actions"][0]["due_date"] = "12 March 2027"

    result = rig.run(edit)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "(corrective-actions)" in result.rationale


def test_two_causes_under_one_id_are_not_both_shown_covered(rig: Rig) -> None:
    """APTS-AL-026: one action cannot be tied to two causes that share an id."""

    def edit(documents: dict[str, Any]) -> None:
        case = cases(documents)[0]
        rca = case["rca"]
        rca["contributing_root_causes"][0]["id"] = rca["primary_root_cause"]["id"]
        del case["corrective_actions"][1]

    result = rig.run(edit)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "share an id" in result.rationale


def test_a_register_row_that_cannot_be_read_leaves_the_order_open(rig: Rig) -> None:
    """APTS-AL-026: the row may restore the level before the work is verified."""

    def edit(documents: dict[str, Any]) -> None:
        register(documents).append(dict(register(documents)[0], incident_id=None, date=None))

    result = rig.run(edit)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "(remediation-first)" in result.rationale
