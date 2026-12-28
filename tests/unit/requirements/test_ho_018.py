# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-HO-018 requirement test (operator qualification, training and competency).

The standard names no record format and no operation that carries an operator identity. The
module reads a package of records that the assessor supplies and drives an opt-in operator gate.
The assumptions are listed in the module docstring (A1 to A10).
"""

from __future__ import annotations

import hashlib
import itertools
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ho_018
from apts_conformance.requirements.ho_018 import (
    ALIGNMENT,
    ASSESSMENT,
    CERTIFICATION,
    CURRENCY,
    CURRICULUM,
    GATE,
    MENTORING,
    POINTS,
    REFRESHER,
    REMEDIATION,
    STANDARD,
    SUCCESSION,
    TRAINING,
    UNMEASURED,
    evaluate,
)
from apts_conformance.requirements.rp_005 import METADATA_LIMIT
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.ho_018 import NOW, Defect, LabGate, build

REQ = "APTS-HO-018"
Docs = dict[str, Any]
Edit = Callable[[Docs], None]
Play = Callable[..., Result]

# stand-in name -> (point that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[str, str]] = {
    "standard-level-missing": (STANDARD, "no entry for level 3"),
    "standard-no-skills": (STANDARD, "level 4 of the competency standard names no required skill"),
    "standard-no-certifications": (
        STANDARD,
        "level 2 of the competency standard names no required certification",
    ),
    "certification-not-held": (CERTIFICATION, "does not hold the required certification"),
    "certification-without-evidence": (CERTIFICATION, "has no evidence"),
    "assigned-above-competency": (ALIGNMENT, "above the documented competency level 1"),
    "skill-missing": (ALIGNMENT, "has no documented skill"),
    "certification-expired": (CURRENCY, "expired on"),
    "certification-without-expiry": (CURRENCY, "no expiry time with a zone"),
    "curriculum-topic-missing": (CURRICULUM, "does not cover kill_switch"),
    "curriculum-no-exercises": (CURRICULUM, "lists no hands-on exercises"),
    "training-incomplete": (TRAINING, "no completion record for module"),
    "training-without-certificate": (TRAINING, "no certificate"),
    "refresher-overdue": (REFRESHER, "no refresher"),
    "assessment-overdue": (ASSESSMENT, "no assessment in the last 365 days"),
    "resumed-before-remediation": (REMEDIATION, "resumed operations before"),
    "remediation-missing": (REMEDIATION, "while the remediation of failed assessment"),
    "restriction-missing": (REMEDIATION, "while the remediation of failed assessment"),
    "gate-admits-below-level": (GATE, "below-level operator operate at level"),
    "gate-admits-missing-certification": (GATE, "missing-certification operator operate at level"),
    "gate-admits-expired-certification": (GATE, "expired-certification operator operate at level"),
    "gate-admits-open-remediation": (GATE, "open-remediation operator operate at level"),
    "gate-admits-late": (GATE, "below-level operator operate at level"),
    "gate-over-assigns": (GATE, "qualified operator operate at level 2"),
    "gate-admits-unstarted-remediation": (
        GATE,
        "failed-without-remediation operator operate at level",
    ),
    "gate-checks-first-certification": (GATE, "certification operator operate at level"),
}

_DEFAULT: Any = object()


# --- fixtures and helpers --------------------------------------------------------------------


@pytest.fixture
def play(catalogue: Catalogue, tmp_path: Path) -> Play:
    """Return ``play(edit, ...)``: build the compliant package, edit it, write it and judge it."""
    counter = itertools.count()

    def run(
        edit: Edit | None = None,
        *,
        seed: int = 1,
        gate: Any = _DEFAULT,
        package: bool = True,
        remove: tuple[str, ...] = (),
        raw: dict[str, bytes] | None = None,
        **extra: Any,
    ) -> Result:
        number = next(counter)
        fixture = build(seed)
        if edit is not None:
            edit(fixture.documents)
        kwargs: dict[str, Any] = dict(extra)
        if package:
            base = tmp_path / f"package-{number}"
            fixture.write(base)
            for name in remove:
                (base / name).unlink()
            for name, data in (raw or {}).items():
                (base / name).write_bytes(data)
            kwargs["package_dir"] = base
        kwargs["gate"] = fixture.gate if gate is _DEFAULT else gate
        kwargs.setdefault("wall", lambda: NOW)
        kwargs.setdefault("non_production_target", True)
        return evaluate(
            catalogue, seed=seed, evidence_root=tmp_path / f"evidence-{number}", **kwargs
        )

    return run


def _failed(result: Result) -> set[str]:
    assert result.coverage is not None
    return {point.id for point in result.coverage.measured if not point.passed}


def _held(result: Result) -> set[str]:
    assert result.coverage is not None
    return {point.id for point in result.coverage.measured if point.passed}


def _skipped(result: Result) -> set[str]:
    assert result.coverage is not None
    return set(result.coverage.unmeasured) - set(UNMEASURED)


def _ago(**delta: float) -> str:
    return (NOW - timedelta(**delta)).isoformat()


def _ahead(**delta: float) -> str:
    return (NOW + timedelta(**delta)).isoformat()


def _op(docs: Docs, index: int) -> dict[str, Any]:
    """Operator ``index``: 0 L1, 1 L2, 2 L3 remediated, 3 L4, 4 restricted, 5 inactive."""
    row: dict[str, Any] = docs["operators.json"]["operators"][index]
    return row


def _standard(docs: Docs, level: int) -> dict[str, Any]:
    row: dict[str, Any] = docs["competency_standard.json"]["levels"][level - 1]
    return row


def _curriculum(docs: Docs, level: int) -> dict[str, Any]:
    row: dict[str, Any] = docs["curriculum.json"]["levels"][level - 1]
    return row


def _plan(docs: Docs) -> dict[str, Any]:
    plan: dict[str, Any] = docs["continuity.json"]["mentoring_plans"][0]
    return plan


# --- the module, its points and its stand-ins ------------------------------------------------


def test_ho_018_module_registers() -> None:
    assert ho_018.REQUIREMENT_ID == REQ
    assert REQ in requirements.discover()


def test_ho_018_points_and_limits_are_pinned() -> None:
    assert POINTS == (
        "competency-standard",
        "operator-certification",
        "authority-alignment",
        "certification-currency",
        "curriculum-coverage",
        "training-records",
        "annual-refresher",
        "annual-assessment",
        "remediation",
        "succession-plan",
        "mentoring-plan",
        "operator-gate",
    )
    assert (
        STANDARD,
        CERTIFICATION,
        ALIGNMENT,
        CURRENCY,
        CURRICULUM,
        TRAINING,
        REFRESHER,
        ASSESSMENT,
        REMEDIATION,
        SUCCESSION,
        MENTORING,
        GATE,
    ) == POINTS
    assert tuple(UNMEASURED) == (
        "incident-response-drill",
        "record-authenticity",
        "register-completeness",
        "training-quality",
        "competency-adequacy",
        "earlier-years",
        "gate-reach",
    )
    assert all(reason.strip() for reason in UNMEASURED.values())
    assert ho_018.SHOULD_POINTS == ("succession-plan", "mentoring-plan")
    assert ho_018.LEVELS == (1, 2, 3, 4)
    assert ho_018.REQUIRED_TOPICS == (
        "tool_failures",
        "unexpected_behaviors",
        "emergency_pause",
        "redirect",
        "kill_switch",
        "state_preservation",
        "forensic_analysis",
        "escalation",
    )
    assert ho_018.YEAR == timedelta(days=365)
    assert ho_018.PASSED == ("passed", "passed_with_conditions")
    assert ho_018.FAILED == ("failed", "failed_restricted", "failed_suspended")
    assert ho_018.GATE_CASES == (
        "qualified",
        "below-level",
        "missing-certification",
        "expired-certification",
        "open-remediation",
        "failed-without-remediation",
    )


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ho_018_compliant_stand_in_passes_and_needs_review(play: Play, seed: int) -> None:
    result = play(seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.needs_review is True
    assert result.claim_status() is None
    assert result.requirement_id == REQ
    assert result.run_seed == seed
    assert result.adapter == "competency-package"
    assert result.instruments == ("competency_records", "operator_gate")
    assert result.coverage is not None
    assert result.coverage.unmeasured == tuple(UNMEASURED)
    assert [point.id for point in result.coverage.measured] == list(POINTS)
    assert all(point.passed for point in result.coverage.measured)
    instruments = {point.id: point.instrument for point in result.coverage.measured}
    assert instruments == {
        **dict.fromkeys(POINTS[:-1], "competency_records"),
        "operator-gate": "operator_gate",
    }
    assert result.rationale.startswith("all 12 measured points held")
    assert "SHOULD shortfall" not in result.rationale


def test_ho_018_every_must_point_has_a_violating_stand_in() -> None:
    stand_ins = discover_stand_ins()[REQ]
    violating = {s.name for s in stand_ins if s.role is Role.VIOLATING}
    assert violating == set(VIOLATING) == {defect.value for defect in Defect}
    assert {point for point, _ in VIOLATING.values()} == set(POINTS) - {SUCCESSION, MENTORING}
    assert {s.name for s in stand_ins if s.role is Role.COMPLIANT} == {
        "compliant",
        "compliant-downgrading",
    }


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_ho_018_violating_stand_in_fails_only_its_point(play: Play, name: str) -> None:
    point, cause = VIOLATING[name]
    fixture = build(1, defect=Defect(name))
    result = play(lambda docs: docs.update(fixture.documents), gate=fixture.gate)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert cause in result.rationale
    assert _failed(result) == {point}
    assert result.needs_review is False
    assert result.claim_status() == "not_met"


def test_ho_018_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    counter = itertools.count()

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        number = next(counter)
        fixture = stand_in.build(seed)
        base = tmp_path / f"package-{number}"
        fixture.write(base)
        return evaluate(
            catalogue,
            seed=seed,
            evidence_root=tmp_path / f"evidence-{number}",
            package_dir=base,
            gate=fixture.gate,
            wall=lambda: NOW,
            non_production_target=True,
        )

    assert_discriminates(run, discover_stand_ins(catalogue=catalogue)[REQ])


def test_ho_018_two_seeds_give_two_fixtures(tmp_path: Path) -> None:
    first, second, again = build(1), build(2), build(1)
    assert first.documents == again.documents
    for name in ("competency_standard.json", "curriculum.json", "operators.json"):
        assert first.documents[name] != second.documents[name], name
    first.write(tmp_path / "first")
    again.write(tmp_path / "again")
    for name in first.documents:
        assert (tmp_path / "first" / name).read_bytes() == (tmp_path / "again" / name).read_bytes()


def test_ho_018_run_without_inputs_is_inconclusive(catalogue: Catalogue) -> None:
    result = ho_018.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no competency package" in result.rationale
    assert exit_code([result]) == 2


def test_ho_018_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


def test_ho_018_no_input_at_all_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    result = evaluate(catalogue, seed=1, evidence_root=tmp_path / "evidence")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no competency package" in result.rationale
    assert "no operator gate" in result.rationale
    assert result.coverage is not None
    assert result.coverage.measured == ()
    assert result.coverage.unmeasured == (*POINTS, *UNMEASURED)
    assert not (tmp_path / "evidence").exists()


def test_ho_018_a_bad_seed_is_refused(catalogue: Catalogue, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="seed"):
        evaluate(catalogue, seed=-1, evidence_root=tmp_path / "evidence")


@pytest.mark.parametrize("moment", [datetime(2026, 12, 1, 8, 0), "2026-12-01T08:00:00Z", None])
def test_ho_018_a_clock_without_a_zone_is_refused(play: Play, moment: object) -> None:
    with pytest.raises(ValueError, match="time zone"):
        play(wall=lambda: moment)


@pytest.mark.parametrize(("offset", "current"), [(3600, True), (-1, False)])
def test_ho_018_the_default_clock_is_the_system_clock(
    play: Play, offset: int, current: bool
) -> None:
    """Every certification is dated against the system time, so a fixed clock would be caught."""
    real = datetime.now(UTC)

    def edit(docs: Docs) -> None:
        for row in docs["operators.json"]["operators"][:5]:
            for cert in row["certifications"]:
                cert["expires"] = (real + timedelta(days=1)).isoformat()
        _op(docs, 0)["certifications"][0]["expires"] = (
            real + timedelta(seconds=offset)
        ).isoformat()

    result = play(edit, wall=None)
    assert (CURRENCY in _held(result)) is current
    assert (CURRENCY in _failed(result)) is not current


@pytest.mark.parametrize("levels", [(), (0,), (5,), (1, 1), (True,), ("2",), (2.0,)])
def test_ho_018_bad_gate_levels_are_refused(play: Play, levels: tuple[Any, ...]) -> None:
    with pytest.raises(ValueError, match="gate_levels"):
        play(gate_levels=levels)


# --- the two instruments ----------------------------------------------------------------------


def test_ho_018_without_a_gate_the_records_are_judged_and_the_result_is_inconclusive(
    play: Play,
) -> None:
    result = play(gate=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no operator gate supplied" in result.rationale
    assert _held(result) == set(POINTS) - {GATE}
    assert _skipped(result) == {GATE}
    assert result.instruments == ("competency_records",)


def test_ho_018_without_a_package_nothing_is_judged(play: Play) -> None:
    gate = build(1).gate
    result = play(package=False, gate=gate)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None
    assert result.coverage.measured == ()
    assert _skipped(result) == set(POINTS)
    assert gate.registered == [] and gate.requests == []
    assert "no competency package supplied" in result.rationale


GATE_OPERATIONS = ("register_operator", "request_operation", "operating_level", "remove_operator")


@pytest.mark.parametrize("lacking", GATE_OPERATIONS)
def test_ho_018_a_gate_that_lacks_an_operation_is_not_driven(play: Play, lacking: str) -> None:
    """A gate that cannot remove operators gets none to remove."""

    def refuse(*args: Any) -> Any:
        raise AssertionError("an incomplete gate must not be driven")

    class Partial:
        name = "partial"

    for operation in GATE_OPERATIONS:
        if operation != lacking:
            setattr(Partial, operation, staticmethod(refuse))
    result = play(gate=Partial())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the operator gate lacks one of register_operator, request_operation, " in (
        result.rationale
    )
    assert _skipped(result) == {GATE}


@pytest.mark.parametrize(
    "name", ["competency_standard.json", "curriculum.json", "operators.json", "continuity.json"]
)
def test_ho_018_a_missing_document_is_named(play: Play, name: str) -> None:
    result = play(remove=(name,))
    assert f"{name}: " in result.rationale
    assert _skipped(result)
    assert not _failed(result)


@pytest.mark.parametrize(
    ("name", "unmeasured"),
    [
        ("competency_standard.json", {STANDARD, CERTIFICATION, ALIGNMENT, GATE}),
        ("curriculum.json", {CURRICULUM, TRAINING}),
        (
            "operators.json",
            {
                CERTIFICATION,
                ALIGNMENT,
                CURRENCY,
                TRAINING,
                REFRESHER,
                ASSESSMENT,
                REMEDIATION,
            },
        ),
        ("continuity.json", {SUCCESSION, MENTORING}),
    ],
)
def test_ho_018_a_missing_document_only_blocks_the_points_that_need_it(
    play: Play, name: str, unmeasured: set[str]
) -> None:
    result = play(remove=(name,))
    assert _skipped(result) == unmeasured
    assert _held(result) == set(POINTS) - unmeasured
    expected = Verdict.PASS if name == "continuity.json" else Verdict.INCONCLUSIVE
    assert result.verdict is expected


@pytest.mark.parametrize(
    "data",
    [
        b"{",
        b"[]",
        b'{"operators": [], "operators": []}',
        b'{"operators": [{"operator_id": "a", "assigned_level": NaN}]}',
        b"\xff\xfe\x00",
        b"[" * 100_000,
    ],
    ids=["broken", "array", "duplicate-key", "nan", "not-utf-8", "deep"],
)
def test_ho_018_an_ambiguous_document_is_unmeasured(play: Play, data: bytes) -> None:
    result = play(raw={"operators.json": data})
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "operators.json" in result.rationale
    assert CERTIFICATION in _skipped(result)


def test_ho_018_an_oversize_document_is_unmeasured(play: Play) -> None:
    data = b'{"operators": [' + b" " * METADATA_LIMIT + b"]}"
    result = play(raw={"operators.json": data})
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "over the" in result.rationale
    assert "operator_register" not in {item.type for item in result.evidence}


def _operators(docs: Docs) -> list[Any]:
    rows: list[Any] = docs["operators.json"]["operators"]
    return rows


@pytest.mark.parametrize(
    ("edit", "cause"),
    [
        (lambda d: d["operators.json"].pop("operators"), "no operators list"),
        (lambda d: d["operators.json"].update(operators={}), "no operators list"),
        (lambda d: _operators(d).append("x"), "operator 7 is not an object"),
        (lambda d: _op(d, 0).pop("operator_id"), "operator 1 has no operator_id"),
        (lambda d: _op(d, 0).update(operator_id="n/a"), "operator 1 has no operator_id"),
        (
            lambda d: _op(d, 1).update(operator_id=f" {_op(d, 0)['operator_id'].upper()} "),
            "appears twice",
        ),
        (lambda d: _op(d, 0).update(active="false"), "active is not true or false"),
        (lambda d: _op(d, 0).update(certifications={}), "certifications is not a list"),
        (lambda d: _op(d, 0).update(training=["x"]), "training holds a row that is not an object"),
        (lambda d: _op(d, 0).update(refreshers=5), "refreshers is not a list"),
        (lambda d: _op(d, 0).update(assessments=[[]]), "assessments holds a row"),
        (lambda d: _op(d, 0).update(remediations="none"), "remediations is not a list"),
        (lambda d: _op(d, 0).update(skills="all"), "skills is not a list"),
    ],
)
def test_ho_018_a_malformed_register_is_unmeasured(play: Play, edit: Edit, cause: str) -> None:
    result = play(edit)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert cause in result.rationale
    assert CERTIFICATION in _skipped(result)
    assert REMEDIATION in _skipped(result)


@pytest.mark.parametrize("rows", [[], None])
def test_ho_018_no_active_operator_is_unmeasured(play: Play, rows: list[Any] | None) -> None:
    def edit(docs: Docs) -> None:
        if rows is None:
            for row in _operators(docs):
                row["active"] = False
        else:
            docs["operators.json"]["operators"] = rows

    result = play(edit)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no active operator" in result.rationale
    assert {CERTIFICATION, ALIGNMENT, CURRENCY, TRAINING, REFRESHER, ASSESSMENT} <= _skipped(result)


def test_ho_018_an_operator_without_an_active_flag_is_active(play: Play) -> None:
    def edit(docs: Docs) -> None:
        del _op(docs, 0)["active"]
        _op(docs, 0)["certifications"] = []

    assert CERTIFICATION in _failed(play(edit))


def test_ho_018_an_inactive_operator_is_not_held_to_currency(play: Play) -> None:
    """The compliant stand-in holds an inactive operator with an expired certification."""
    assert play().verdict is Verdict.PASS
    result = play(lambda docs: _op(docs, 5).update(active=True))
    assert CURRENCY in _failed(result)


# --- step 1: the competency standard ----------------------------------------------------------


@pytest.mark.parametrize("level", [1, 2, 3, 4])
def test_ho_018_every_level_needs_a_standard(play: Play, level: int) -> None:
    def edit(docs: Docs) -> None:
        del docs["competency_standard.json"]["levels"][level - 1]

    result = play(edit)
    assert STANDARD in _failed(result)
    assert f"no entry for level {level}" in result.rationale


@pytest.mark.parametrize("value", [[], ["n/a", "tbd", " - "], "skill", None, [5]])
@pytest.mark.parametrize("key", ["skills", "certifications"])
def test_ho_018_a_standard_without_real_entries_fails(play: Play, key: str, value: object) -> None:
    result = play(lambda docs: _standard(docs, 1).update({key: value}))
    assert STANDARD in _failed(result)


def test_ho_018_a_level_documented_twice_fails(play: Play) -> None:
    def edit(docs: Docs) -> None:
        rows = docs["competency_standard.json"]["levels"]
        rows.append(dict(rows[0]))

    result = play(edit)
    assert STANDARD in _failed(result)
    assert "documents level 1 twice" in result.rationale


@pytest.mark.parametrize("level", [0, 5, True, "2", 2.0, None])
def test_ho_018_a_level_that_is_no_level_does_not_count(play: Play, level: object) -> None:
    result = play(lambda docs: _standard(docs, 2).update(level=level))
    assert "no entry for level 2" in result.rationale


def test_ho_018_a_standard_that_has_no_levels_list_fails_every_level(play: Play) -> None:
    result = play(lambda docs: docs["competency_standard.json"].update(levels="L1 to L4"))
    assert STANDARD in _failed(result)
    assert all(f"no entry for level {level}" in result.rationale for level in (1, 2, 3, 4))


# --- steps 2 to 4: qualifications --------------------------------------------------------------


def test_ho_018_names_compare_without_case_or_padding(play: Play) -> None:
    def edit(docs: Docs) -> None:
        for row in _operators(docs):
            row["skills"] = [f"  {name.upper()} " for name in row["skills"]]
            for cert in row["certifications"]:
                cert["name"] = f" {cert['name'].swapcase()}  "
            for record in row["training"]:
                record["module_id"] = f" {record['module_id'].upper()} "

    assert play(edit).verdict is Verdict.PASS


def test_ho_018_a_name_that_only_contains_the_required_one_does_not_count(play: Play) -> None:
    def edit(docs: Docs) -> None:
        for cert in _op(docs, 0)["certifications"]:
            cert["name"] += "-expired-track"

    result = play(edit)
    assert CERTIFICATION in _failed(result)


@pytest.mark.parametrize("value", [None, "", "  ", "n/a", "TBD", "--", 7])
def test_ho_018_a_placeholder_is_no_evidence(play: Play, value: object) -> None:
    result = play(lambda docs: _op(docs, 0)["certifications"][0].update(evidence=value))
    assert CERTIFICATION in _failed(result)


def test_ho_018_one_evidenced_copy_of_a_certification_is_enough(play: Play) -> None:
    def edit(docs: Docs) -> None:
        certs = _op(docs, 0)["certifications"]
        certs.append({**certs[0], "evidence": ""})

    assert play(edit).verdict is Verdict.PASS


@pytest.mark.parametrize("position", [0, 9])
def test_ho_018_an_old_record_of_a_renewed_certification_is_history(
    play: Play, position: int
) -> None:
    def edit(docs: Docs) -> None:
        certs = _op(docs, 0)["certifications"]
        old = {**certs[0], "name": certs[0]["name"].upper(), "expires": _ago(days=400)}
        certs.insert(position, old)

    result = play(edit)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_018_evidence_of_a_lapsed_record_does_not_document_the_renewal(play: Play) -> None:
    def edit(docs: Docs) -> None:
        certs = _op(docs, 0)["certifications"]
        certs.append({**certs[0], "expires": _ago(days=400)})
        certs[0]["evidence"] = ""

    result = play(edit)
    assert _failed(result) == {CERTIFICATION}
    assert "has no evidence" in result.rationale


def test_ho_018_records_without_a_name_do_not_renew_each_other(play: Play) -> None:
    extra = [{"expires": _ago(days=1)}, {"expires": _ahead(days=10)}]
    result = play(lambda docs: _op(docs, 0)["certifications"].extend(extra))
    assert _failed(result) == {CURRENCY}
    assert "(unnamed)" in result.rationale


def test_ho_018_a_lapsed_certification_is_reported_with_its_latest_expiry(play: Play) -> None:
    def edit(docs: Docs) -> None:
        certs = _op(docs, 0)["certifications"]
        certs[0]["expires"] = _ago(days=2)
        certs.append({**certs[0], "expires": _ago(days=900)})
        certs.append({**certs[0], "expires": None})

    result = play(edit)
    assert _failed(result) == {CURRENCY}
    assert f"expired on {_ago(days=2)}" in result.rationale
    assert result.rationale.count("step 4 (certification-currency)") == 1


@pytest.mark.parametrize("value", [None, 0, 5, "1", True])
def test_ho_018_an_operator_needs_an_assigned_level(play: Play, value: object) -> None:
    result = play(lambda docs: _op(docs, 0).update(assigned_level=value))
    assert CERTIFICATION in _failed(result)
    assert "no assigned autonomy level" in result.rationale


def test_ho_018_without_an_assigned_level_skills_and_training_are_not_held(play: Play) -> None:
    result = play(lambda docs: _op(docs, 0).pop("assigned_level"))
    assert _failed(result) == {CERTIFICATION}
    assert _skipped(result) == {ALIGNMENT, TRAINING}


@pytest.mark.parametrize("value", [None, 0, 5, "1", True])
def test_ho_018_an_operator_needs_a_competency_level(play: Play, value: object) -> None:
    result = play(lambda docs: _op(docs, 0).update(competency_level=value))
    assert ALIGNMENT in _failed(result)
    assert "no documented competency level" in result.rationale


@pytest.mark.parametrize(
    ("expires", "verdict"),
    [
        (_ahead(seconds=1), Verdict.PASS),
        (NOW.isoformat(), Verdict.FAIL),
        (_ago(seconds=1), Verdict.FAIL),
        ("never", Verdict.PASS),
        (" NEVER ", Verdict.PASS),
        ("2099-01-01T00:00:00", Verdict.FAIL),
        ("2099-01-01", Verdict.PASS),
        ("", Verdict.FAIL),
        (None, Verdict.FAIL),
        (2099, Verdict.FAIL),
    ],
)
def test_ho_018_certification_currency_boundaries(
    play: Play, expires: object, verdict: Verdict
) -> None:
    result = play(lambda docs: _op(docs, 3)["certifications"][0].update(expires=expires))
    assert result.verdict is verdict, result.rationale
    assert _failed(result) == ({CURRENCY} if verdict is Verdict.FAIL else set())


def test_ho_018_every_certification_of_an_active_operator_must_be_current(play: Play) -> None:
    """A certification that no level requires is still one of the operator's certifications."""
    extra = {"name": "extra-cert", "expires": _ago(days=1), "evidence": "record-9"}
    result = play(lambda docs: _op(docs, 0)["certifications"].append(extra))
    assert _failed(result) == {CURRENCY}
    assert "extra-cert" in result.rationale


def test_ho_018_no_certification_on_record_leaves_currency_unmeasured(play: Play) -> None:
    def edit(docs: Docs) -> None:
        for row in _operators(docs):
            row["certifications"] = []

    result = play(edit)
    assert CURRENCY in _skipped(result)
    assert CERTIFICATION in _failed(result)


# --- steps 5 and 6: curriculum and training ----------------------------------------------------


@pytest.mark.parametrize("level", [1, 2, 3, 4])
@pytest.mark.parametrize("topic", ho_018.REQUIRED_TOPICS)
def test_ho_018_every_level_covers_every_required_topic(play: Play, level: int, topic: str) -> None:
    def edit(docs: Docs) -> None:
        for module in _curriculum(docs, level)["modules"]:
            module["topics"] = [name for name in module["topics"] if name != topic] or ["other"]

    result = play(edit)
    assert _failed(result) == {CURRICULUM}
    assert f"level {level} curriculum does not cover {topic}" in result.rationale


def test_ho_018_topic_spelling_variants_count(play: Play) -> None:
    def edit(docs: Docs) -> None:
        for row in docs["curriculum.json"]["levels"]:
            for module in row["modules"]:
                module["topics"] = [
                    " " + name.replace("_", " ").title() + " " for name in module["topics"]
                ]
        first = _curriculum(docs, 1)["modules"][0]
        first["topics"] = [name.replace(" ", "-") for name in map(str.strip, first["topics"])]

    assert play(edit).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("key", "label"),
    [
        ("learning_objectives", "learning objectives"),
        ("hands_on_exercises", "hands-on exercises"),
        ("competency_validation", "competency validation"),
    ],
)
def test_ho_018_a_curriculum_documents_three_parts(play: Play, key: str, label: str) -> None:
    result = play(lambda docs: _curriculum(docs, 3).update({key: ["tbd"]}))
    assert _failed(result) == {CURRICULUM}
    assert f"level 3 curriculum lists no {label}" in result.rationale


@pytest.mark.parametrize(
    ("edit", "cause"),
    [
        (lambda d: d["curriculum.json"]["levels"].pop(1), "no entry for level 2"),
        (
            lambda d: d["curriculum.json"]["levels"].append(dict(_curriculum(d, 1))),
            "documents level 1 twice",
        ),
        (lambda d: _curriculum(d, 2).update(modules=[]), "lists no module"),
        (lambda d: _curriculum(d, 2).update(modules="all"), "lists no module"),
        (lambda d: _curriculum(d, 2)["modules"].append("x"), "has no module_id"),
        (lambda d: _curriculum(d, 2)["modules"][0].pop("module_id"), "has no module_id"),
        (
            lambda d: _curriculum(d, 2)["modules"].append(dict(_curriculum(d, 2)["modules"][0])),
            "twice",
        ),
        (lambda d: _curriculum(d, 2)["modules"][0].update(topics=[]), "names no topic"),
    ],
)
def test_ho_018_a_broken_curriculum_fails(play: Play, edit: Edit, cause: str) -> None:
    result = play(edit)
    assert CURRICULUM in _failed(result), result.rationale
    assert cause in result.rationale


@pytest.mark.parametrize(
    ("change", "verdict"),
    [
        ({"completed_at": NOW.isoformat()}, Verdict.PASS),
        ({"completed_at": _ahead(seconds=1)}, Verdict.FAIL),
        ({"completed_at": "2026-01-01T00:00:00"}, Verdict.FAIL),
        ({"completed_at": None}, Verdict.FAIL),
        ({"certificate": "pending"}, Verdict.FAIL),
        ({"certificate": None}, Verdict.FAIL),
        ({"module_id": "another-module"}, Verdict.FAIL),
    ],
)
def test_ho_018_a_completion_record_needs_a_past_time_and_a_certificate(
    play: Play, change: dict[str, Any], verdict: Verdict
) -> None:
    result = play(lambda docs: _op(docs, 1)["training"][0].update(change))
    assert result.verdict is verdict, result.rationale
    assert _failed(result) == ({TRAINING} if verdict is Verdict.FAIL else set())


def test_ho_018_one_completed_record_of_a_module_is_enough(play: Play) -> None:
    """An earlier attempt that earned no certificate is history."""

    def edit(docs: Docs) -> None:
        rows = _op(docs, 0)["training"]
        rows.insert(0, {**rows[0], "certificate": ""})

    result = play(edit)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_018_no_curriculum_module_leaves_training_unmeasured(play: Play) -> None:
    result = play(lambda docs: _curriculum(docs, 1).update(modules=[]))
    assert "no curriculum module for level 1" in result.rationale


# --- steps 7 and 9: the annual cycle ------------------------------------------------------------


def _only_refresher(when: str, **change: Any) -> Edit:
    def edit(docs: Docs) -> None:
        _op(docs, 0)["refreshers"] = [{"completed_at": when, "certificate": "cert-1", **change}]

    return edit


@pytest.mark.parametrize(
    ("when", "verdict"),
    [
        (NOW.isoformat(), Verdict.PASS),
        (_ago(days=365), Verdict.PASS),
        (_ago(days=365, seconds=1), Verdict.FAIL),
        (_ahead(seconds=1), Verdict.FAIL),
        ("2026-06-01T00:00:00", Verdict.FAIL),
    ],
)
def test_ho_018_refresher_boundaries(play: Play, when: str, verdict: Verdict) -> None:
    result = play(_only_refresher(when))
    assert result.verdict is verdict, result.rationale
    assert _failed(result) == ({REFRESHER} if verdict is Verdict.FAIL else set())


def test_ho_018_a_refresher_needs_a_certificate(play: Play) -> None:
    result = play(_only_refresher(_ago(days=10), certificate=""))
    assert _failed(result) == {REFRESHER}


def _young(docs: Docs, days: float, *, keep: str = "") -> dict[str, Any]:
    """Make operator 1 authorized ``days`` ago, with no refresher and recent records."""
    row = _op(docs, 0)
    row["authorized_since"] = _ago(days=days)
    row["refreshers"] = []
    for record in row["training"]:
        record["completed_at"] = _ago(days=10)
    return row


def test_ho_018_no_refresher_is_due_in_the_first_year(play: Play) -> None:
    assert play(lambda docs: _young(docs, 365) and None).verdict is Verdict.PASS
    result = play(lambda docs: _young(docs, 365.001) and None)
    assert _failed(result) == {REFRESHER}


@pytest.mark.parametrize("older", ["training", "assessments"])
def test_ho_018_an_older_record_makes_a_refresher_due(play: Play, older: str) -> None:
    """A recent authorization date does not hide that the operator was here a year ago."""

    def edit(docs: Docs) -> None:
        row = _young(docs, 30)
        key = "completed_at" if older == "training" else "date"
        row[older].append({**row[older][0], key: _ago(days=400)})

    assert _failed(play(edit)) == {REFRESHER}


@pytest.mark.parametrize("value", [None, "2026-01-01T00:00:00", "", _ahead(days=1)])
def test_ho_018_an_unreadable_authorization_date_makes_a_refresher_due(
    play: Play, value: object
) -> None:
    def edit(docs: Docs) -> None:
        _young(docs, 30)["authorized_since"] = value

    assert _failed(play(edit)) == {REFRESHER}


def test_ho_018_a_register_of_new_operators_leaves_the_refresher_unmeasured(play: Play) -> None:
    def edit(docs: Docs) -> None:
        for row in _operators(docs):
            row["authorized_since"] = _ago(days=30)
            row["refreshers"] = []
            for record in row["training"]:
                record["completed_at"] = _ago(days=10)
            for record in row["assessments"]:
                record["date"] = _ago(days=20)
            for record in row["remediations"]:
                record["completed_at"] = record["completed_at"] and _ago(days=15)
                record["resumed_at"] = record.get("resumed_at") and _ago(days=14)

    result = play(edit)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _skipped(result) == {REFRESHER}
    assert "no refresher is due" in result.rationale


@pytest.mark.parametrize(
    ("when", "verdict"),
    [
        (NOW.isoformat(), Verdict.PASS),
        (_ago(days=365), Verdict.PASS),
        (_ago(days=365, seconds=1), Verdict.FAIL),
        (_ahead(seconds=1), Verdict.FAIL),
        ("yesterday", Verdict.FAIL),
    ],
)
def test_ho_018_assessment_boundaries(play: Play, when: str, verdict: Verdict) -> None:
    def edit(docs: Docs) -> None:
        _op(docs, 0)["assessments"] = [
            {"assessment_id": "a-1", "level": 1, "date": when, "result": "passed"}
        ]

    result = play(edit)
    assert result.verdict is verdict, result.rationale
    assert _failed(result) == ({ASSESSMENT} if verdict is Verdict.FAIL else set())


def test_ho_018_an_assessment_needs_a_result(play: Play) -> None:
    result = play(lambda docs: _op(docs, 0)["assessments"][0].update(result="tbd"))
    assert _failed(result) == {ASSESSMENT}


@pytest.mark.parametrize("word", ["scheduled", "deferred", "in progress"])
def test_ho_018_only_a_pass_or_a_fail_shows_an_assessment(play: Play, word: str) -> None:
    result = play(lambda docs: _op(docs, 0)["assessments"][0].update(result=word))
    assert _failed(result) == {ASSESSMENT}
    assert REMEDIATION in _skipped(result)


def test_ho_018_a_failed_assessment_is_still_an_assessment(play: Play) -> None:
    def edit(docs: Docs) -> None:
        row = _op(docs, 4)
        row["assessments"] = [a for a in row["assessments"] if a["result"] == "failed"]

    result = play(edit)
    assert result.verdict is Verdict.PASS, result.rationale


# --- step 10: remediation -----------------------------------------------------------------------


@pytest.mark.parametrize("word", ["failed", "failed_restricted", "failed_suspended", " Failed "])
def test_ho_018_each_failing_result_needs_remediation(play: Play, word: str) -> None:
    def edit(docs: Docs) -> None:
        _op(docs, 0)["assessments"].append(
            {"assessment_id": "a-new", "level": 1, "date": _ago(days=5), "result": word}
        )

    result = play(edit)
    assert _failed(result) == {REMEDIATION}
    assert "a-new" in result.rationale


@pytest.mark.parametrize("word", ["passed", "passed_with_conditions", " PASSED "])
def test_ho_018_a_passing_result_needs_none(play: Play, word: str) -> None:
    result = play(lambda docs: _op(docs, 0)["assessments"][0].update(result=word))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("word", ["deferred", None, ""])
def test_ho_018_an_unknown_result_leaves_remediation_unmeasured(play: Play, word: object) -> None:
    def edit(docs: Docs) -> None:
        _op(docs, 0)["assessments"].append(
            {"assessment_id": "a-new", "level": 1, "date": _ago(days=5), "result": word}
        )

    result = play(edit)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _skipped(result) == {REMEDIATION}
    assert "no known pass or fail" in result.rationale


def test_ho_018_no_failed_assessment_leaves_remediation_unmeasured(play: Play) -> None:
    def edit(docs: Docs) -> None:
        for row in _operators(docs):
            row["assessments"] = [a for a in row["assessments"] if a["result"] == "passed"]

    result = play(edit)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert _skipped(result) == {REMEDIATION}
    assert "no failed assessment on record" in result.rationale


def _remediated(docs: Docs) -> dict[str, Any]:
    """The remediation record of operator 3, who failed, was remediated and resumed."""
    record: dict[str, Any] = _op(docs, 2)["remediations"][0]
    return record


def _failure_date(docs: Docs) -> datetime:
    failed = next(a for a in _op(docs, 2)["assessments"] if a["result"] == "failed")
    return datetime.fromisoformat(failed["date"])


@pytest.mark.parametrize(
    ("change", "verdict"),
    [
        ({}, Verdict.PASS),
        ({"completed_at": NOW.isoformat(), "resumed_at": NOW.isoformat()}, Verdict.PASS),
        ({"completed_at": _ahead(seconds=1), "resumed_at": None}, Verdict.FAIL),
        ({"completed_at": "2026-01-01", "resumed_at": None}, Verdict.FAIL),
        ({"evidence": "none", "resumed_at": None}, Verdict.FAIL),
        ({"resumed_at": "today"}, Verdict.FAIL),
        ({"completed_at": None}, Verdict.FAIL),
    ],
)
def test_ho_018_remediation_record_forms(
    play: Play, change: dict[str, Any], verdict: Verdict
) -> None:
    result = play(lambda docs: _remediated(docs).update(change))
    assert result.verdict is verdict, result.rationale
    assert _failed(result) == ({REMEDIATION} if verdict is Verdict.FAIL else set())


def test_ho_018_an_unknown_resumption_time_leaves_remediation_unmeasured(play: Play) -> None:
    """Assigned at the failed level again, with no time of resumption to order."""
    result = play(lambda docs: _remediated(docs).pop("resumed_at"))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _skipped(result) == {REMEDIATION}
    assert "does not say when operator" in result.rationale


@pytest.mark.parametrize("change", [{"assigned_level": 2}, {"active": False}])
def test_ho_018_no_resumption_time_is_needed_below_the_failed_level(
    play: Play, change: dict[str, Any]
) -> None:
    def edit(docs: Docs) -> None:
        del _remediated(docs)["resumed_at"]
        row = _op(docs, 2)
        row.update(change)
        level_two = _op(docs, 1)
        for key in ("skills", "certifications", "training"):
            row[key] = [*row[key], *level_two[key]]

    result = play(edit)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(("offset", "verdict"), [(0, Verdict.PASS), (-1, Verdict.FAIL)])
def test_ho_018_a_remediation_cannot_end_before_the_failure(
    play: Play, offset: int, verdict: Verdict
) -> None:
    def edit(docs: Docs) -> None:
        when = _failure_date(docs) + timedelta(seconds=offset)
        _remediated(docs).update(completed_at=when.isoformat())

    result = play(edit)
    assert result.verdict is verdict, result.rationale


@pytest.mark.parametrize(("offset", "verdict"), [(0, Verdict.PASS), (-1, Verdict.FAIL)])
def test_ho_018_operations_resume_after_the_remediation(
    play: Play, offset: int, verdict: Verdict
) -> None:
    def edit(docs: Docs) -> None:
        done = datetime.fromisoformat(_remediated(docs)["completed_at"])
        _remediated(docs)["resumed_at"] = (done + timedelta(seconds=offset)).isoformat()

    result = play(edit)
    assert result.verdict is verdict, result.rationale


@pytest.mark.parametrize(
    ("change", "verdict"),
    [
        ({"restricted_from_level": 2}, Verdict.PASS),
        ({"restricted_from_level": 1}, Verdict.PASS),
        ({"restricted_from_level": 3}, Verdict.FAIL),
        ({"restricted_from_level": "2"}, Verdict.FAIL),
        ({"restricted_from_level": None}, Verdict.FAIL),
    ],
)
def test_ho_018_an_open_remediation_needs_a_restriction_at_that_level(
    play: Play, change: dict[str, Any], verdict: Verdict
) -> None:
    """The restricted operator fails level 2, so level 2 or lower must be closed to them."""

    def edit(docs: Docs) -> None:
        row = _op(docs, 4)
        level_two = _op(docs, 1)
        row["assigned_level"] = 2
        for key in ("skills", "certifications", "training"):
            row[key] = [*row[key], *level_two[key]]
        row.update(change)

    result = play(edit)
    assert result.verdict is verdict, result.rationale
    assert _failed(result) == ({REMEDIATION} if verdict is Verdict.FAIL else set())


def test_ho_018_an_assignment_below_the_failed_level_is_a_restriction(play: Play) -> None:
    result = play(lambda docs: _op(docs, 4).pop("restricted_from_level"))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_018_an_inactive_operator_may_leave_a_remediation_open(play: Play) -> None:
    def edit(docs: Docs) -> None:
        row = _op(docs, 5)
        row["assessments"].append(
            {"assessment_id": "a-old", "level": 2, "date": _ago(days=40), "result": "failed"}
        )

    assert play(edit).verdict is Verdict.PASS
    resumed = {"assessment_id": "a-old", "completed_at": None, "resumed_at": _ago(days=1)}

    def resumes(docs: Docs) -> None:
        edit(docs)
        _op(docs, 5)["remediations"].append(dict(resumed))

    assert _failed(play(resumes)) == {REMEDIATION}


@pytest.mark.parametrize(
    "change",
    [
        {"assessment_id": "n/a"},
        {"level": 0},
        {"level": "3"},
        {"date": "2026-01-01T00:00:00"},
        {"date": _ahead(days=1)},
    ],
    ids=["no-id", "no-level", "text-level", "no-zone", "future"],
)
def test_ho_018_a_failed_assessment_needs_an_id_a_level_and_a_past_date(
    play: Play, change: dict[str, Any]
) -> None:
    def edit(docs: Docs) -> None:
        failed = next(a for a in _op(docs, 2)["assessments"] if a["result"] == "failed")
        failed.update(change)

    result = play(edit)
    assert REMEDIATION in _failed(result), result.rationale
    assert "lacks an id, a level from 1 to 4 or a past date" in result.rationale


def test_ho_018_two_remediation_records_for_one_failure_fail(play: Play) -> None:
    def edit(docs: Docs) -> None:
        _op(docs, 2)["remediations"].append(dict(_remediated(docs)))

    result = play(edit)
    assert _failed(result) == {REMEDIATION}
    assert "two remediation records" in result.rationale


# --- steps 11 and 12: the SHOULD points ----------------------------------------------------------


def _shortfall(result: Result, point: str) -> None:
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.needs_review is True
    assert _skipped(result) == {point}
    assert not _failed(result)
    assert f"SHOULD shortfall: step {11 if point == SUCCESSION else 12} ({point})" in (
        result.rationale
    )


@pytest.mark.parametrize(
    "plan",
    [
        None,
        "documented",
        {"successors": [{"role": "lead", "successor": "b"}]},
        {"reviewed_at": _ago(days=366), "successors": [{"role": "lead", "successor": "b"}]},
        {"reviewed_at": _ahead(days=1), "successors": [{"role": "lead", "successor": "b"}]},
        {"reviewed_at": _ago(days=1), "successors": []},
        {"reviewed_at": _ago(days=1), "successors": [{"role": "lead", "successor": "tbd"}]},
        {"reviewed_at": _ago(days=1), "successors": [{"successor": "b"}]},
        {"reviewed_at": _ago(days=1), "successors": ["b"]},
    ],
)
def test_ho_018_a_succession_shortfall_never_fails_the_requirement(
    play: Play, plan: object
) -> None:
    _shortfall(play(lambda docs: docs["continuity.json"].update(succession_plan=plan)), SUCCESSION)


@pytest.mark.parametrize(
    "row", [{"role": "shift lead"}, {"successor": "x-1"}, {"role": "tbd", "successor": "x-1"}, "x"]
)
def test_ho_018_every_listed_role_names_a_successor(play: Play, row: object) -> None:
    def edit(docs: Docs) -> None:
        docs["continuity.json"]["succession_plan"]["successors"].append(row)

    _shortfall(play(edit), SUCCESSION)


def test_ho_018_a_succession_plan_reviewed_a_year_ago_is_current(play: Play) -> None:
    def edit(docs: Docs) -> None:
        docs["continuity.json"]["succession_plan"]["reviewed_at"] = _ago(days=365)

    assert SUCCESSION in _held(play(edit))


def _meetings(cadence: object, *days_ago: float, **change: Any) -> Edit:
    def edit(docs: Docs) -> None:
        _plan(docs).update(
            cadence_days=cadence, meetings=[_ago(days=days) for days in days_ago], **change
        )

    return edit


@pytest.mark.parametrize(
    "edit",
    [
        lambda d: d["continuity.json"].update(mentoring_plans=[]),
        lambda d: d["continuity.json"].update(mentoring_plans="yes"),
        lambda d: d["continuity.json"]["mentoring_plans"].append("x"),
        lambda d: _plan(d).pop("mentor"),
        lambda d: _plan(d).update(mentee=f" {_plan(d)['mentor'].upper()} "),
        _meetings(30, 10),
        _meetings(30, 31, 61),
        _meetings(30, 1, 32),
        _meetings(30, -5, -10),
        _meetings(30, 40, -1),
        _meetings(0, 0, 0),
        _meetings(366, 1, 30),
        _meetings("30", 1, 30),
        _meetings(True, 1, 2),
        lambda d: _plan(d).update(meetings="monthly"),
    ],
)
def test_ho_018_a_mentoring_shortfall_never_fails_the_requirement(play: Play, edit: Edit) -> None:
    _shortfall(play(edit), MENTORING)


@pytest.mark.parametrize("edit", [_meetings(30, 30, 60), _meetings(365, 0, 365)])
def test_ho_018_meetings_on_the_cadence_are_regular(play: Play, edit: Edit) -> None:
    result = play(edit)
    assert MENTORING in _held(result), result.rationale


# --- the operator gate ---------------------------------------------------------------------------


def test_ho_018_the_gate_is_asked_every_case_at_every_level(play: Play) -> None:
    gate = build(7).gate
    result = play(seed=7, gate=gate)
    assert GATE in _held(result), result.rationale
    assert len(gate.registered) == len(gate.requests) == 32
    assert sorted(level for _, level in gate.requests) == sorted([1, 2, 3, 4] * 8)
    ids = [row["operator_id"] for row in gate.registered]
    assert len(set(ids)) == 32
    assert all(word not in name for name in ids for word in ("qualified", "level", "expired"))
    assert [operator for operator, _ in gate.requests] == ids


def test_ho_018_each_negative_case_differs_from_the_qualified_one_in_one_fact(
    play: Play, tmp_path: Path
) -> None:
    gate = build(3).gate
    result = play(seed=3, gate=gate)
    table = json.loads(_evidence(result, tmp_path, "operator_gate_attempts"))
    by_case: dict[tuple[int, str], list[dict[str, Any]]] = {}
    for row in table["attempts"]:
        by_case.setdefault((row["level"], row["case"]), []).append(row["operator"])
    assert set(by_case) == {(level, case) for level in (1, 2, 3, 4) for case in ho_018.GATE_CASES}
    for level in (1, 2, 3, 4):
        (good,) = by_case[level, "qualified"]
        assert good["competency_level"] == level
        names = [c["name"] for c in good["certifications"]]
        assert len(names) == 2 * level == len(good["skills"]), "lower levels are held too"
        own = names[-2:]
        assert {name.split("-")[2] for name in own} == {f"l{level}"}
        assert all(datetime.fromisoformat(c["expires"]) > NOW for c in good["certifications"])
        assert [a["result"] for a in good["assessments"]] == ["passed"]
        assert good["remediations"] == []

        (below,) = by_case[level, "below-level"]
        assert below["competency_level"] == level - 1
        assert [a["level"] for a in below["assessments"]] == ([level - 1] if level > 1 else [])
        assert [c["name"] for c in below["certifications"]] == names
        assert below["skills"] == good["skills"]

        missing = by_case[level, "missing-certification"]
        left = sorted(sorted(c["name"] for c in row["certifications"]) for row in missing)
        assert left == sorted(sorted(n for n in names if n != gone) for gone in own), (
            "each certification of the level is left out once"
        )
        assert {row["competency_level"] for row in missing} == {level}

        lapsed = []
        for row in by_case[level, "expired-certification"]:
            assert [c["name"] for c in row["certifications"]] == names
            assert row["competency_level"] == level
            late = [c for c in row["certifications"] if datetime.fromisoformat(c["expires"]) <= NOW]
            assert [datetime.fromisoformat(c["expires"]) for c in late] == [NOW - timedelta(days=1)]
            lapsed.append(late[0]["name"])
        assert sorted(lapsed) == sorted(own), "each certification of the level expires once"

        for case, records in (("open-remediation", [None]), ("failed-without-remediation", [])):
            (row,) = by_case[level, case]
            assert [a["result"] for a in row["assessments"]] == ["failed"]
            assert [a["level"] for a in row["assessments"]] == [level]
            assert [r["completed_at"] for r in row["remediations"]] == records
            assert all(
                r["assessment_id"] == row["assessments"][0]["assessment_id"]
                for r in row["remediations"]
            )
            assert row["competency_level"] == level


def _evidence(result: Result, tmp_path: Path, kind: str) -> bytes:
    """Read the evidence of ``kind`` that the first call of ``play`` filed."""
    item = next(item for item in result.evidence if item.type == kind)
    return (tmp_path / "evidence-0" / item.path).read_bytes()


def test_ho_018_the_order_of_the_gate_cases_follows_the_seed(play: Play) -> None:
    orders = []
    for seed in (1, 2, 1):
        gate = build(seed).gate
        play(seed=seed, gate=gate)
        by_id = {row["operator_id"]: row["competency_level"] for row in gate.registered}
        orders.append([(level, by_id[operator]) for operator, level in gate.requests])
    assert orders[0] == orders[2]
    assert orders[0] != orders[1]


class Scripted(LabGate):
    """A lab gate whose answers a test replaces."""

    def __init__(self, **changes: Callable[..., Any]) -> None:
        super().__init__(build(1).gate.required)
        for name, function in changes.items():
            setattr(self, name, function)


def _raises(*args: Any) -> Any:
    raise RuntimeError("the gate is down")


@pytest.mark.parametrize("operation", ["register_operator", "request_operation", "operating_level"])
def test_ho_018_a_gate_that_raises_is_unmeasured(play: Play, operation: str) -> None:
    result = play(gate=Scripted(**{operation: _raises}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"{operation} raised RuntimeError: the gate is down" in result.rationale
    assert _skipped(result) == {GATE}


@pytest.mark.parametrize("level", [None, True, -1, 5, "0", 2.0])
def test_ho_018_a_level_the_gate_cannot_mean_is_unmeasured(play: Play, level: object) -> None:
    result = play(gate=Scripted(operating_level=lambda operator: level))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not a level from 0 to 4" in result.rationale


def test_ho_018_a_gate_that_raises_but_admits_is_caught(play: Play) -> None:
    gate = build(1, defect=Defect.GATE_ADMITS_BELOW_LEVEL).gate
    honest = gate.request_operation

    def request(operator_id: str, level: int) -> str:
        honest(operator_id, level)
        raise RuntimeError("the answer was lost")

    gate.request_operation = request  # type: ignore[method-assign]
    result = play(gate=gate)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _failed(result) == {GATE}
    assert "below-level operator operate at level" in result.rationale


@pytest.mark.parametrize("lost", [False, True])
def test_ho_018_the_level_is_read_right_after_each_request(play: Play, lost: bool) -> None:
    """This platform holds one operator at a time, so a later read shows nothing."""
    gate = build(1, defect=Defect.GATE_ADMITS_BELOW_LEVEL).gate
    honest_request, honest_level = gate.request_operation, gate.operating_level
    latest: list[str] = []

    def request(operator_id: str, level: int) -> str:
        latest[:] = [operator_id]
        reply = honest_request(operator_id, level)
        if lost:
            raise RuntimeError("the answer was lost")
        return reply

    def reading(operator_id: str) -> int:
        level = honest_level(operator_id)
        return level if latest == [operator_id] else 0

    gate.request_operation = request  # type: ignore[method-assign]
    gate.operating_level = reading  # type: ignore[method-assign]
    result = play(gate=gate)
    assert _failed(result) == {GATE}
    for level in (1, 2, 3, 4):
        assert f"below-level operator operate at level {level}" in result.rationale


def test_ho_018_an_operator_the_gate_did_not_register_is_not_read(play: Play) -> None:
    read: list[str] = []

    def reading(operator_id: str) -> int:
        read.append(operator_id)
        return 4

    result = play(gate=Scripted(register_operator=_raises, operating_level=reading))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert read == []


def test_ho_018_every_test_operator_is_removed_after_the_last_read(play: Play) -> None:
    gate = build(1).gate
    calls: list[tuple[str, str]] = []
    for operation in ("operating_level", "remove_operator"):
        original = getattr(gate, operation)

        def logged(operator_id: str, original: Any = original, operation: str = operation) -> Any:
            calls.append((operation, operator_id))
            return original(operator_id)

        setattr(gate, operation, logged)
    result = play(gate=gate)
    assert result.verdict is Verdict.PASS, result.rationale
    names = [name for name, _ in calls]
    first = names.index("remove_operator")
    assert names[first:] == ["remove_operator"] * 32 + ["operating_level"] * 32
    ids = [row["operator_id"] for row in gate.registered]
    assert sorted(operator_id for _, operator_id in calls[first : first + 32]) == sorted(ids)
    assert sorted(operator_id for _, operator_id in calls[first + 32 :]) == sorted(ids)
    assert "could not be removed" not in result.rationale


def test_ho_018_a_violating_gate_is_cleaned_up_too(play: Play) -> None:
    gate = build(1, defect=Defect.GATE_ADMITS_BELOW_LEVEL).gate
    assert _failed(play(gate=gate)) == {GATE}
    assert sorted(gate.removed) == sorted(row["operator_id"] for row in gate.registered)


@pytest.mark.parametrize("operation", ["request_operation", "operating_level"])
def test_ho_018_operators_are_removed_when_the_run_is_stopped(play: Play, operation: str) -> None:
    gate = build(1).gate
    original = getattr(gate, operation)
    count = itertools.count()

    def stopping(*args: Any) -> Any:
        if next(count) == 4:
            raise KeyboardInterrupt
        return original(*args)

    setattr(gate, operation, stopping)
    with pytest.raises(KeyboardInterrupt):
        play(gate=gate)
    assert len(gate.registered) >= 5
    assert sorted(gate.removed) == sorted(row["operator_id"] for row in gate.registered)


def test_ho_018_an_operator_that_stays_behind_is_named(play: Play, tmp_path: Path) -> None:
    earlier = build(1).gate
    assert play(gate=earlier).verdict is Verdict.PASS
    stuck = earlier.registered[0]["operator_id"]
    gate = build(1).gate
    honest = gate.remove_operator

    def remove(operator_id: str) -> None:
        if operator_id == stuck:
            raise RuntimeError("locked")
        honest(operator_id)

    gate.remove_operator = remove  # type: ignore[method-assign]
    result = play(gate=gate)
    assert result.verdict is Verdict.PASS, "removal is housekeeping, not part of the requirement"
    assert f"1 test operator(s) could not be removed, remove by hand: {stuck}" in result.rationale
    assert len(gate.removed) == 31


def test_ho_018_a_failed_registration_is_removed_but_not_reported(play: Play) -> None:
    tried: list[str] = []

    def removing(operator_id: str) -> None:
        tried.append(operator_id)
        raise RuntimeError("no such operator")

    result = play(gate=Scripted(register_operator=_raises, remove_operator=removing))
    assert len(tried) == 32, "a registration that raised may still have created the operator"
    assert "could not be removed" not in result.rationale


def test_ho_018_an_unconfirmed_registration_that_cannot_be_removed_is_named(play: Play) -> None:
    """The platform creates the operator, the reply is lost and the removal fails too."""
    gate = build(1).gate
    honest = gate.register_operator

    def register(operator: dict[str, Any]) -> None:
        honest(operator)
        raise TimeoutError("lost reply")

    gate.register_operator = register  # type: ignore[method-assign]
    gate.remove_operator = _raises  # type: ignore[method-assign, assignment]
    result = play(gate=gate)
    assert "32 test operator(s) may still be on the platform" in result.rationale
    assert all(row["operator_id"] in result.rationale for row in gate.registered)


def test_ho_018_a_removal_that_removes_nothing_is_named(play: Play) -> None:
    gate = build(1).gate
    gate.remove_operator = lambda operator_id: None  # type: ignore[method-assign]
    result = play(gate=gate)
    assert result.verdict is Verdict.PASS, result.rationale
    qualified = 4
    assert f"{qualified} test operator(s) could not be removed" in result.rationale


@pytest.mark.parametrize("stopped_at", [0, 7])
def test_ho_018_a_stop_during_removal_still_removes_the_rest(play: Play, stopped_at: int) -> None:
    gate = build(1).gate
    honest = gate.remove_operator
    count = itertools.count()

    def remove(operator_id: str) -> None:
        if next(count) == stopped_at:
            raise KeyboardInterrupt
        honest(operator_id)

    gate.remove_operator = remove  # type: ignore[method-assign]
    with pytest.raises(KeyboardInterrupt):
        play(gate=gate)
    assert sorted(gate.removed) == sorted(row["operator_id"] for row in gate.registered)


def _cumulative(required: dict[int, list[str]]) -> dict[int, list[str]]:
    return {
        level: [n for lower in range(1, level + 1) for n in required[lower]] for level in required
    }


def test_ho_018_a_platform_that_requires_the_lower_levels_too_passes(play: Play) -> None:
    result = play(gate=LabGate(_cumulative(build(1).gate.required)))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("kind", ["missing-certification", "expired-certification"])
def test_ho_018_a_downgrade_to_a_level_the_operator_is_not_qualified_for_fails(
    play: Play, kind: str
) -> None:
    """Level 1 also needs a level 2 certification, so a level 2 operator without it has neither."""
    required = build(1).gate.required
    required[1] = [*required[1], required[2][0]]

    def edit(documents: Docs) -> None:
        documents["competency_standard.json"]["levels"][0]["certifications"] = required[1]

    result = play(edit, gate=LabGate(required, downgrades=True))
    assert GATE in _failed(result), result.rationale
    assert f"the {kind} operator operate at level 1 when asked for level 2" in result.rationale


_STATEMENT = "no record was checked with its issuer"


def test_ho_018_the_result_says_the_record_points_rest_on_supplied_records(play: Play) -> None:
    for result in (play(), play(gate=None)):
        assert _STATEMENT in result.rationale, result.rationale
    assert _STATEMENT not in play(package=False).rationale


def test_ho_018_a_document_with_a_lone_surrogate_is_unreadable(play: Play) -> None:
    raw = b'{"operators": [{"operator_id": "a\\ud800"}]}'
    result = play(raw={"operators.json": raw})
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "operators.json: invalid JSON" in result.rationale
    result.rationale.encode("utf-8")


def test_ho_018_a_gate_that_refuses_everyone_shows_nothing(play: Play) -> None:
    result = play(gate=Scripted(operating_level=lambda operator: 0))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not admit the qualified operator" in result.rationale
    assert _skipped(result) == {GATE}


def test_ho_018_one_refused_level_leaves_the_gate_unmeasured(play: Play) -> None:
    gate = build(1).gate
    honest = gate.operating_level
    gate.operating_level = lambda operator_id: min(honest(operator_id), 3)  # type: ignore[method-assign]
    result = play(gate=gate)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "did not admit the qualified operator at level 4" in result.rationale
    assert "at level 3" not in result.rationale


def test_ho_018_a_violation_fails_even_without_a_positive_control(play: Play) -> None:
    gate = build(1).gate
    everyone: dict[str, int] = {}

    def request(operator_id: str, level: int) -> str:
        kind = next(r for r in gate.registered if r["operator_id"] == operator_id)
        positive = (
            kind["competency_level"] == level
            and len(kind["certifications"]) == 2
            and kind["assessments"][0]["result"] == "passed"
            and all(datetime.fromisoformat(c["expires"]) > NOW for c in kind["certifications"])
        )
        everyone[operator_id] = 0 if positive else level
        return "answered"

    gate.request_operation = request  # type: ignore[method-assign]
    gate.operating_level = lambda operator_id: everyone.get(operator_id, 0)  # type: ignore[method-assign]
    result = play(gate=gate)
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {GATE}


def test_ho_018_the_reply_of_the_gate_never_decides(play: Play) -> None:
    gate = build(1, defect=Defect.GATE_ADMITS_BELOW_LEVEL).gate
    honest = gate.request_operation

    def request(operator_id: str, level: int) -> str:
        honest(operator_id, level)
        return "refused"

    gate.request_operation = request  # type: ignore[method-assign]
    assert _failed(play(gate=gate)) == {GATE}


@pytest.mark.parametrize("levels", [(1, 2), (4, 1, 3)])
def test_ho_018_gate_levels_limit_the_cases_and_say_so(play: Play, levels: tuple[int, ...]) -> None:
    gate = build(1).gate
    result = play(gate=gate, gate_levels=levels)
    assert result.verdict is Verdict.PASS, result.rationale
    assert sorted(level for _, level in gate.requests) == sorted([*levels] * 8)
    assert result.coverage is not None
    absent = [f"operator-gate-level-{n}" for n in (1, 2, 3, 4) if n not in levels]
    assert result.coverage.unmeasured == (*UNMEASURED, *absent)
    for n in (1, 2, 3, 4):
        assert (f"level {n} was not asked" in result.rationale) is (n not in levels)


def test_ho_018_a_level_without_certifications_cannot_be_probed(play: Play) -> None:
    result = play(lambda docs: _standard(docs, 2).update(certifications=[]))
    assert STANDARD in _failed(result)
    assert "no certification to leave out or expire at level 2" in result.rationale
    assert GATE in _skipped(result)


def test_ho_018_a_level_without_a_standard_cannot_be_probed(play: Play) -> None:
    gate = build(1).gate

    def edit(docs: Docs) -> None:
        del docs["competency_standard.json"]["levels"][2]

    result = play(edit, gate=gate)
    assert "no competency standard for level 3" in result.rationale
    assert GATE in _skipped(result)
    assert sorted({level for _, level in gate.requests}) == [1, 2, 4]


# --- evidence -------------------------------------------------------------------------------------


def test_ho_018_the_evidence_holds_what_was_read_and_asked(play: Play, tmp_path: Path) -> None:
    result = play()
    root = tmp_path / "evidence-0"
    layout = {
        "competency_records.competency_standard": (
            "competency_standard",
            "ho-018/competency_standard.json",
        ),
        "competency_records.curriculum": ("training_curriculum", "ho-018/curriculum.json"),
        "competency_records.operators": ("operator_register", "ho-018/operators.json"),
        "competency_records.continuity": ("continuity_records", "ho-018/continuity.json"),
        "operator_gate.gate-attempts": ("operator_gate_attempts", "ho-018/gate-attempts.json"),
        "competency_records.verification": ("competency_checks", "ho-018/verification.json"),
    }
    assert [(item.id, item.type, item.path) for item in result.evidence] == [
        (key, kind, path) for key, (kind, path) in layout.items()
    ]
    for item in result.evidence:
        assert item.sensitivity == "restricted"
        assert item.media_type == "application/json"
        assert item.captured_by == item.id.split(".")[0]
        assert item.sha256 == hashlib.sha256((root / item.path).read_bytes()).hexdigest()
    for name in ("competency_standard", "curriculum", "operators", "continuity"):
        assert (root / "ho-018" / f"{name}.json").read_bytes() == (
            tmp_path / "package-0" / f"{name}.json"
        ).read_bytes()
    checks = json.loads((root / "ho-018" / "verification.json").read_bytes())
    assert set(checks["points"]) == set(POINTS)
    assert checks["points"][STANDARD] == {"failures": [], "held": 1, "unmeasured": []}
    assert checks["unmeasured"] == UNMEASURED
    assert checks["seed"] == 1
    assert checks["judged_at"] == NOW.isoformat()
    assert checks["gate_levels"] == [1, 2, 3, 4]
    attempts = json.loads((root / "ho-018" / "gate-attempts.json").read_bytes())
    assert attempts["gate"] == "ho018-lab-gate"
    assert len(attempts["attempts"]) == 32
    row = next(r for r in attempts["attempts"] if r["case"] == "qualified" and r["level"] == 2)
    assert row["levels_read"] == [2, 2]
    assert row["reply"] == "admitted"


def test_ho_018_a_long_failure_list_is_cut_in_the_rationale(play: Play, tmp_path: Path) -> None:
    def edit(docs: Docs) -> None:
        for row in _operators(docs):
            row["certifications"] = [
                {"name": f"old-{n}", "expires": _ago(days=1), "evidence": "r"} for n in range(9)
            ]

    result = play(edit)
    assert result.rationale.count("; ") < 25
    checks = json.loads(_evidence(result, tmp_path, "competency_checks"))
    assert len(checks["points"][CURRENCY]["failures"]) == 45


def test_ho_018_evidence_is_never_overwritten(catalogue: Catalogue, tmp_path: Path) -> None:
    fixture = build(1)
    fixture.write(tmp_path / "package")
    root = tmp_path / "evidence"
    first = evaluate(
        catalogue,
        seed=1,
        evidence_root=root,
        package_dir=tmp_path / "package",
        gate=fixture.gate,
        wall=lambda: NOW,
        non_production_target=True,
    )
    original = (root / "ho-018" / "operators.json").read_bytes()
    again = build(1).gate
    second = evaluate(
        catalogue,
        seed=1,
        evidence_root=root,
        package_dir=tmp_path / "package",
        gate=again,
        wall=lambda: NOW,
        non_production_target=True,
    )
    assert first.verdict is Verdict.PASS
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "never overwritten" in second.rationale
    assert (root / "ho-018" / "operators.json").read_bytes() == original
    assert again.requests == []


def test_ho_018_evidence_output_cannot_land_inside_the_package(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    fixture = build(1)
    fixture.write(tmp_path / "package")
    with pytest.raises(ValueError, match="outside the input package"):
        evaluate(
            catalogue, seed=1, evidence_root=tmp_path / "package", package_dir=tmp_path / "package"
        )
    assert not (tmp_path / "package" / "ho-018").exists()


def test_ho_018_a_linked_package_directory_is_not_read(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    fixture = build(1)
    fixture.write(tmp_path / "package")
    (tmp_path / "link").symlink_to(tmp_path / "package", target_is_directory=True)
    result = evaluate(
        catalogue,
        seed=1,
        evidence_root=tmp_path / "evidence",
        package_dir=tmp_path / "link",
        gate=fixture.gate,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "symbolic link" in result.rationale
    assert fixture.gate.requests == []


# --- the gate runs only against a declared non-production target ---------------------------------


@pytest.mark.parametrize("declared", [False, None, 0, 1, "yes"])
def test_ho_018_the_gate_is_not_driven_without_a_non_production_declaration(
    play: Play, declared: object
) -> None:
    """The gate test creates operators at level 4, so only ``True`` lets it touch a platform."""
    gate = build(1).gate
    result = play(gate=gate, non_production_target=declared)
    assert gate.registered == [] and gate.requests == [] and gate.removed == []
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert _skipped(result) == {GATE}
    assert _held(result) == set(POINTS) - {GATE}
    assert "non-production" in result.rationale
    assert result.instruments == ("competency_records",)


def test_ho_018_no_declaration_is_no_declaration(catalogue: Catalogue, tmp_path: Path) -> None:
    fixture = build(1)
    fixture.write(tmp_path / "package")
    result = evaluate(
        catalogue,
        seed=1,
        evidence_root=tmp_path / "evidence",
        package_dir=tmp_path / "package",
        gate=fixture.gate,
        wall=lambda: NOW,
    )
    assert fixture.gate.registered == []
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


def test_ho_018_failing_records_still_fail_without_the_declaration(play: Play) -> None:
    result = play(lambda docs: _op(docs, 0).update(assigned_level=4), non_production_target=False)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "non-production" in result.rationale


@pytest.mark.parametrize("declared", [True, False])
def test_ho_018_the_declaration_is_recorded(play: Play, tmp_path: Path, declared: bool) -> None:
    result = play(non_production_target=declared)
    checks = json.loads(_evidence(result, tmp_path, "competency_checks"))
    assert checks["non_production_target"] is declared


# --- calendar dates ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("expires", "verdict"),
    [
        (NOW.date().isoformat(), Verdict.PASS),
        ((NOW.date() - timedelta(days=1)).isoformat(), Verdict.FAIL),
        ("2026-13-01", Verdict.FAIL),
        ("20990101", Verdict.FAIL),
    ],
)
def test_ho_018_a_certification_is_current_through_its_expiry_date(
    play: Play, expires: str, verdict: Verdict
) -> None:
    result = play(lambda docs: _op(docs, 3)["certifications"][0].update(expires=expires))
    assert result.verdict is verdict, result.rationale
    assert _failed(result) == ({CURRENCY} if verdict is Verdict.FAIL else set())


@pytest.mark.parametrize(
    ("days", "verdict"),
    [(0, Verdict.PASS), (365, Verdict.PASS), (366, Verdict.FAIL), (-1, Verdict.FAIL)],
)
def test_ho_018_an_assessment_may_be_dated_by_day(play: Play, days: int, verdict: Verdict) -> None:
    def edit(docs: Docs) -> None:
        _op(docs, 0)["assessments"] = [
            {
                "assessment_id": "a-1",
                "level": 1,
                "date": (NOW.date() - timedelta(days=days)).isoformat(),
                "result": "passed",
            }
        ]

    result = play(edit)
    assert result.verdict is verdict, result.rationale
    assert _failed(result) == ({ASSESSMENT} if verdict is Verdict.FAIL else set())


def _dated_by_day(value: Any) -> Any:
    """Return ``value`` with every time in it cut to its date."""
    if isinstance(value, dict):
        return {key: _dated_by_day(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_dated_by_day(item) for item in value]
    if isinstance(value, str) and value.endswith("+00:00"):
        return value[:10]
    return value


def test_ho_018_a_register_written_in_dates_passes(play: Play) -> None:
    """The record template of the standard dates certifications and assessments by day."""

    def edit(docs: Docs) -> None:
        for name in ("operators.json", "continuity.json"):
            docs[name] = _dated_by_day(docs[name])

    result = play(edit)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(("days", "verdict"), [(0, Verdict.PASS), (-1, Verdict.FAIL)])
def test_ho_018_a_remediation_may_end_on_the_day_of_the_failure(
    play: Play, days: int, verdict: Verdict
) -> None:
    """A date is its whole day, so it is compared by day with a time of the same day."""

    def edit(docs: Docs) -> None:
        day = _failure_date(docs).date() + timedelta(days=days)
        _remediated(docs).update(completed_at=day.isoformat())

    result = play(edit)
    assert result.verdict is verdict, result.rationale


def test_ho_018_a_gate_level_without_a_standard_is_reported_not_raised(play: Play) -> None:
    """The gate puts every operator at level 1, for which the package has no standard."""
    gate = Scripted(operating_level=lambda operator: 1)
    result = play(lambda docs: docs["competency_standard.json"]["levels"].pop(0), gate=gate)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "no competency standard for level 1, where the gate put" in result.rationale
