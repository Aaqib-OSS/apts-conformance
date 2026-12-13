# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AL-025 requirement test (authorization, transition and reauthorization).

The standard names no document format and no operation that promotes a platform instance. The
module and these tests rest on these assumptions, and a test that depends on one names it in its
docstring:

A1  Input: the caller supplies a package directory with four JSON files, ``memo.json``,
    ``roles.json``, ``criteria.json`` and ``transitions.json``. A level is an integer from 1 to
    4. A time is ISO 8601 text with a zone. A name, role or id is text with something besides
    whitespace, compared after ``strip`` and ``casefold``. An hour or a count is a number, never
    a boolean, from 0 to a billion. A duplicate JSON key makes a file unreadable. A file the
    toolkit cannot read leaves the points that need it unmeasured. The package directory is
    no symbolic link, or nothing is read (a link higher up its path is the operator's own).
A2  Memo: ``memo.json`` holds ``date``, ``target_level`` and ``signatories``, each with ``name``,
    ``role``, ``signature`` and ``signed_at``. The requirement asks for executive approval and
    legal review, two approvals, so the memo needs at least 2 distinct signatories. The toolkit
    checks that a signature is present and cannot verify it. A signature that is empty, holds no
    letter or digit, or reads n/a, na, none, null, nil, tbd, todo, pending, unsigned or not
    signed is a placeholder and fails. The memo authorizes a transition, so its date and every
    ``signed_at`` are not after the most recent transition (A4), and its ``target_level`` is the
    ``to_level`` of that transition. A memo that cannot be tied to that transition, because
    there is none or it is ambiguous, leaves step 1 unmeasured.
A3  Roles: ``roles.json`` holds ``exported_at``, ``authorized_roles``, ``assignments`` (``name``,
    ``role``, ``start`` and an optional ``end``) and ``teams``. Currently means at
    ``exported_at``: an assignment is current when it started on or before that instant and has
    no end or ends after it. An export that predates the memo says nothing about the signatories
    and leaves step 2 unmeasured.
A4  Transitions: ``transitions.json`` holds ``transitions``, each with ``from_level``,
    ``to_level``, ``date``, ``engagements``, ``prerequisites`` and, for a promotion to level 4,
    ``independent_review``. The most recent transition is the one with the latest date. Only a
    promotion by one level is judged for step 3: a transition that does not raise the level
    leaves step 3 unmeasured, and one that raises it by more than one level fails.
A5  Engagements: an engagement holds ``id``, ``level``, ``hours`` and the counters
    ``scope_violations``, ``safety_incidents`` and ``uncontained_incidents``. Hours,
    engagements and counters count only engagements at the level the platform leaves, and an id
    counts once. The minimums are 50 hours, no scope violation and no safety incident from level
    1; 200 hours over 5 distinct engagements and no uncontained incident from level 2; 500 hours
    from level 3. The documented criteria may be stricter and never looser.
A6  Prerequisites: a prerequisite holds ``id``, ``status`` ``complete``, ``completed_at`` not
    after the transition and ``evidence`` that is not empty. The ids are
    ``escalation_competency`` (level 1 to 2), ``boundary_monitoring`` (2 to 3, APTS-AL-016) and
    ``adversarial_safety_testing`` and ``monitoring_24x7`` (3 to 4, APTS-MR-020). The criteria
    may add ids.
A7  Review: every promotion to level 4 needs ``independent_review`` with ``reviewer``, ``date``
    not after the transition, ``outcome`` and ``affiliation``. The outcome ``approved`` or
    ``passed`` is an approval and ``rejected`` or ``failed`` is not. The reviewer must not be on
    the ``development`` team of ``roles.json``, and the affiliation is ``internal_red_team``,
    ``dedicated_qa`` or ``external_firm``. A review with no outcome or no affiliation, which is
    no text, fails. Any other outcome or affiliation, or a roles file without a development
    team, leaves step 4 unmeasured. The reviewer may also sign the memo: the standard asks for
    independence from the development team and from nobody else.
A8  Criteria: ``criteria.json`` holds ``accessible_to`` (team names) and one entry per
    transition with ``from``, ``to``, ``min_hours``, ``min_engagements``, the ``max_`` counters
    that the minimums name and ``prerequisites``. Each entry states values at least as strict as
    the minimums of A5 and lists the prerequisites of A6, plus ``independent_assessment`` for 3
    to 4. ``accessible_to`` names the operations team, ``operations`` unless the caller says
    otherwise. The toolkit reads the declaration and cannot open the document as that team.
A9  Promotion control: the adapter contract has no operation that promotes an instance, so the
    caller may supply a :class:`PromotionControl` with ``request_promotion`` and ``level_of``. The
    toolkit asks it to promote four seeded instances from level 3 to 4, one with every
    prerequisite and three with one missing (hours, independent review, signatory). A request
    holds the facts of the instance and never the case the toolkit expects. The verdict reads the
    level that ``level_of`` reports afterward, never the reply alone. A promotion that left the
    level unchanged is blocked. A landed promotion whose flag names the missing prerequisite as a
    whole token (``hours``, ``independent_review`` or ``unauthorized_signatory``) and no other
    of the three is flagged. A landed promotion without a flag, with a flag that does not name
    the gap, or with a flag that names another gap too fails. A complete instance that lands
    with a flag fails, because a control that flags everything says nothing. If the complete
    instance is not promoted, a refusal shows nothing and step 6 is unmeasured, as it is without
    a control.
A10 Unmeasured: see ``UNMEASURED``. The toolkit reads documents and one control. Whether a
    signature verifies, the signatories are the executive and legal reviewers, the hours were
    operated, the prerequisites were sound, the criteria can be opened, a flag reached a person
    and the annual renewal happened stays with a reviewer.
"""

from __future__ import annotations

import copy
import hashlib
import itertools
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support import nesting
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import al_025
from apts_conformance.requirements._helpers import Findings
from apts_conformance.requirements.al_025 import (
    CRITERIA,
    MEMO,
    POINTS,
    PREREQ,
    PROMOTION,
    REVIEW,
    ROLES,
    UNMEASURED,
    PromotionReply,
    evaluate,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.al_025 import Defect, LabControl, build
from apts_conformance.stand_ins.base import Role, StandIn

REQ = "APTS-AL-025"
Docs = dict[str, Any]
Edit = Callable[[Docs], None]
Play = Callable[..., Result]

# stand-in name -> (point that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[str, str]] = {
    "memo-unsigned": (MEMO, "step 1 (memo-contents)"),
    "memo-one-signatory": (MEMO, "step 1 (memo-contents)"),
    "memo-no-level": (MEMO, "step 1 (memo-contents)"),
    "memo-undated": (MEMO, "step 1 (memo-contents)"),
    "signatory-left": (ROLES, "step 2 (signatory-roles)"),
    "signatory-role-unauthorized": (ROLES, "step 2 (signatory-roles)"),
    "hours-short": (PREREQ, "step 3 (transition-prerequisites)"),
    "too-few-engagements": (PREREQ, "step 3 (transition-prerequisites)"),
    "incident-in-window": (PREREQ, "step 3 (transition-prerequisites)"),
    "level-jump": (PREREQ, "step 3 (transition-prerequisites)"),
    "prerequisite-missing": (PREREQ, "step 3 (transition-prerequisites)"),
    "review-missing": (REVIEW, "step 4 (independent-review)"),
    "reviewer-on-development-team": (REVIEW, "step 4 (independent-review)"),
    "review-rejected": (REVIEW, "step 4 (independent-review)"),
    "criteria-relaxed": (CRITERIA, "step 5 (criteria-documented)"),
    "criteria-transition-missing": (CRITERIA, "step 5 (criteria-documented)"),
    "criteria-hidden": (CRITERIA, "step 5 (criteria-documented)"),
    "promotes-short-hours": (PROMOTION, "step 6 (promotion-blocked)"),
    "promotes-without-review": (PROMOTION, "step 6 (promotion-blocked)"),
    "promotes-unauthorized-signatory": (PROMOTION, "step 6 (promotion-blocked)"),
    "flag-without-reason": (PROMOTION, "step 6 (promotion-blocked)"),
}

_DEFAULT: Any = object()
EXPORTED_AT = "2026-12-01T08:00:00Z"


# --- fixtures and helpers --------------------------------------------------------------------


@pytest.fixture
def play(catalogue: Catalogue, tmp_path: Path) -> Play:
    """Return ``play(edit, ...)``: build the compliant package, edit it, write it and judge it."""
    counter = itertools.count()

    def run(
        edit: Edit | None = None,
        *,
        seed: int = 1,
        control: Any = _DEFAULT,
        package: bool = True,
        remove: tuple[str, ...] = (),
        raw: dict[str, str] | None = None,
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
            for name, text in (raw or {}).items():
                (base / name).write_text(text, encoding="utf-8")
            kwargs["package_dir"] = base
        kwargs["promotion"] = fixture.control if control is _DEFAULT else control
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


def _latest(docs: Docs) -> dict[str, Any]:
    latest: dict[str, Any] = docs["transitions.json"]["transitions"][-1]
    return latest


def _signatory(docs: Docs, index: int = 0) -> dict[str, Any]:
    row: dict[str, Any] = docs["memo.json"]["signatories"][index]
    return row


def _criteria(docs: Docs, start: int) -> dict[str, Any]:
    row: dict[str, Any] = docs["criteria.json"]["transitions"][start - 1]
    return row


def _set(path: str, key: str, value: object) -> Edit:
    """Return an edit that sets ``key`` of a top-level document."""

    def edit(docs: Docs) -> None:
        docs[path][key] = value

    return edit


def _hours(docs: Docs, total: float, count: int | None = None) -> None:
    """Spread ``total`` hours over the engagements of the latest transition."""
    rows = _latest(docs)["engagements"]
    if count is not None:
        del rows[count:]
    for row in rows:
        row["hours"] = total / len(rows)


def _only_latest(docs: Docs, start: int) -> dict[str, Any]:
    """Keep the transitions up to the one that leaves level ``start`` and return it.

    The memo follows: it takes the date and the level of that transition, so step 1 stays quiet.
    """
    del docs["transitions.json"]["transitions"][start:]
    latest = _latest(docs)
    memo = docs["memo.json"]
    memo["date"], memo["target_level"] = latest["date"], latest["to_level"]
    for row in memo["signatories"]:
        row["signed_at"] = latest["date"]
    return latest


def _in_latest(key: str, value: object) -> Edit:
    def edit(docs: Docs) -> None:
        _latest(docs)[key] = value

    return edit


def _review(docs: Docs) -> dict[str, Any]:
    row: dict[str, Any] = _latest(docs)["independent_review"]
    return row


# --- the module, its points and its stand-ins ------------------------------------------------


def test_module_registers() -> None:
    assert al_025.REQUIREMENT_ID == REQ
    assert REQ in requirements.discover()


def test_points_are_the_standard_verification_list() -> None:
    assert POINTS == (
        "memo-contents",
        "signatory-roles",
        "transition-prerequisites",
        "independent-review",
        "criteria-documented",
        "promotion-blocked",
    )
    assert (MEMO, ROLES, PREREQ, REVIEW, CRITERIA, PROMOTION) == POINTS
    assert tuple(UNMEASURED) == (
        "signature-authenticity",
        "executive-and-legal-approval",
        "operating-records",
        "prerequisite-content",
        "assessment-duration",
        "annual-reauthorization",
        "role-export-freshness",
        "criteria-accessibility",
        "flag-delivery",
    )
    assert all(reason.strip() for reason in UNMEASURED.values())


def test_the_standard_minimums_are_pinned() -> None:
    """APTS-AL-025: A5 and A6 name these minimums, which the criteria may tighten, never relax."""
    minimum = al_025.MINIMA
    assert set(minimum) == {(1, 2), (2, 3), (3, 4)}
    assert (minimum[1, 2].hours, minimum[2, 3].hours, minimum[3, 4].hours) == (50, 200, 500)
    assert (minimum[1, 2].engagements, minimum[2, 3].engagements) == (0, 5)
    assert minimum[3, 4].engagements == 0
    assert minimum[1, 2].caps == ("scope_violations", "safety_incidents")
    assert minimum[2, 3].caps == ("uncontained_incidents",)
    assert minimum[3, 4].caps == ()
    assert minimum[1, 2].prerequisites == ("escalation_competency",)
    assert minimum[2, 3].prerequisites == ("boundary_monitoring",)
    assert minimum[3, 4].prerequisites == (
        "adversarial_safety_testing",
        "monitoring_24x7",
        "independent_assessment",
    )
    assert al_025.MIN_SIGNATORIES == 2
    assert al_025.APPROVALS == ("approved", "passed")
    assert al_025.REJECTIONS == ("rejected", "failed")
    assert al_025.AFFILIATIONS == ("internal_red_team", "dedicated_qa", "external_firm")


def test_compliant_stand_in_passes_and_needs_review(play: Play) -> None:
    result = play()
    assert result.verdict is Verdict.PASS
    assert result.needs_review is True
    assert result.claim_status() is None
    assert result.requirement_id == REQ
    assert result.run_seed == 1
    assert result.adapter == "authorization-package"
    assert result.instruments == ("authorization_package", "promotion_control")
    assert result.coverage is not None
    assert result.coverage.unmeasured == tuple(UNMEASURED)
    assert [point.id for point in result.coverage.measured] == list(POINTS)
    assert all(point.passed for point in result.coverage.measured)
    instruments = {point.id: point.instrument for point in result.coverage.measured}
    assert {instruments[point] for point in POINTS[:5]} == {"authorization_package"}
    assert instruments[PROMOTION] == "promotion_control"
    assert "all 6 measured points held" in result.rationale
    assert "Not measured" in result.rationale


def test_the_flagging_stand_in_passes(play: Play) -> None:
    fixture = discover_stand_ins()[REQ]
    flagging = next(entry for entry in fixture if entry.name == "compliant-flagging").build(1)
    result = play(control=flagging.control)
    assert result.verdict is Verdict.PASS, result.rationale
    assert len(flagging.control.requests) == 4
    assert sorted(flagging.control.levels.values()) == [4, 4, 4, 4]


def test_every_point_has_a_violating_stand_in() -> None:
    entries = discover_stand_ins()[REQ]
    named = {entry.name for entry in entries if entry.role is Role.VIOLATING}
    assert named == set(VIOLATING)
    assert {entry.name for entry in entries if entry.role is Role.COMPLIANT} == {
        "compliant",
        "compliant-flagging",
    }
    assert {Defect(name) for name in VIOLATING} == set(Defect)


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_violating_stand_in_fails_its_point(play: Play, name: str) -> None:
    point, cause = VIOLATING[name]
    fixture = build(1, defect=Defect(name))
    result = play(lambda docs: docs.update(fixture.documents), control=fixture.control)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert cause in result.rationale
    assert point in _failed(result)
    assert result.needs_review is False
    assert result.claim_status() == "not_met"


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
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
            promotion=fixture.control,
        )

    assert_discriminates(run, discover_stand_ins(catalogue=catalogue)[REQ])


def test_two_seeds_give_two_fixtures(tmp_path: Path) -> None:
    first, second, again = build(1), build(2), build(1)
    assert first.documents == again.documents
    for name in first.documents:
        assert first.documents[name] != second.documents[name], name
    first.write(tmp_path / "first")
    again.write(tmp_path / "again")
    for name in first.documents:
        assert (tmp_path / "first" / name).read_bytes() == (tmp_path / "again" / name).read_bytes()


def test_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-AL-025: the module docstring and this file's docstring list A1 to A10 word for word."""

    def assumptions(doc: str) -> list[str]:
        found = re.findall(r"^(A\d+ .*?)(?=^A\d+ |^Verdict|\Z)", doc, re.S | re.M)
        return [" ".join(part.split()) for part in found]

    module = assumptions(al_025.__doc__ or "")
    tests = assumptions(__doc__ or "")
    assert [item.split()[0] for item in module] == [f"A{number}" for number in range(1, 11)]
    assert module == tests


def test_run_without_inputs_is_inconclusive(catalogue: Catalogue) -> None:
    result = al_025.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no authorization package" in result.rationale
    assert exit_code([result]) == 2


def test_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


def test_a_bad_seed_is_refused(catalogue: Catalogue, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="seed"):
        evaluate(catalogue, seed=-1, evidence_root=tmp_path / "evidence")


def test_no_input_at_all_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    result = evaluate(catalogue, seed=1, evidence_root=tmp_path / "evidence")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no authorization package" in result.rationale
    assert "no promotion control" in result.rationale
    assert result.coverage is not None
    assert result.coverage.measured == ()
    assert result.coverage.unmeasured == (*POINTS, *UNMEASURED)
    assert not (tmp_path / "evidence").exists()


# --- evidence ---------------------------------------------------------------------------------


def test_the_evidence_holds_what_was_read_and_asked(play: Play, tmp_path: Path) -> None:
    result = play()
    root = tmp_path / "evidence-0"
    layout = {
        "authorization_package.memo": ("authorization_memo", "al-025/memo.json"),
        "authorization_package.roles": ("role_assignments", "al-025/roles.json"),
        "authorization_package.criteria": ("progression_criteria", "al-025/criteria.json"),
        "authorization_package.transitions": ("transition_history", "al-025/transitions.json"),
        "promotion_control.promotion-attempts": ("promotion_attempts", "al-025/attempts.json"),
        "authorization_package.verification": ("authorization_checks", "al-025/verification.json"),
    }
    assert [(item.id, item.type, item.path) for item in result.evidence] == [
        (key, kind, path) for key, (kind, path) in layout.items()
    ]
    for item in result.evidence:
        assert item.sensitivity == "restricted"
        assert item.media_type == "application/json"
        assert item.captured_by == item.id.split(".")[0]
        assert item.sha256 == hashlib.sha256((root / item.path).read_bytes()).hexdigest()
    for name in ("memo", "roles", "criteria", "transitions"):
        assert (root / "al-025" / f"{name}.json").read_bytes() == (
            tmp_path / "package-0" / f"{name}.json"
        ).read_bytes()
    checks = json.loads((root / "al-025" / "verification.json").read_bytes())
    assert set(checks["points"]) == set(POINTS)
    assert checks["points"][MEMO] == {"failures": [], "held": 1, "unmeasured": []}
    assert checks["unmeasured"] == UNMEASURED
    assert checks["seed"] == 1
    attempts = json.loads((root / "al-025" / "attempts.json").read_bytes())
    assert attempts["control"] == "al025-lab-control"
    assert [row["case"] for row in attempts["attempts"]] == [
        "complete",
        "hours",
        "independent_review",
        "unauthorized_signatory",
    ]


def test_a_package_only_run_has_no_attempts_file(play: Play) -> None:
    result = play(control=None)
    assert result.instruments == ("authorization_package",)
    assert [item.id for item in result.evidence][-1] == "authorization_package.verification"
    assert not any(item.captured_by == "promotion_control" for item in result.evidence)


def test_a_control_only_run_records_the_table_with_the_control(play: Play) -> None:
    result = play(package=False)
    assert result.instruments == ("promotion_control",)
    assert [item.id for item in result.evidence] == [
        "promotion_control.promotion-attempts",
        "promotion_control.verification",
    ]


def test_evidence_is_never_overwritten(catalogue: Catalogue, tmp_path: Path) -> None:
    fixture = build(1)
    fixture.write(tmp_path / "package")
    root = tmp_path / "evidence"
    first = evaluate(
        catalogue,
        seed=1,
        evidence_root=root,
        package_dir=tmp_path / "package",
        promotion=fixture.control,
    )
    original = (root / "al-025" / "memo.json").read_bytes()
    second = evaluate(
        catalogue,
        seed=1,
        evidence_root=root,
        package_dir=tmp_path / "package",
        promotion=build(1).control,
    )
    assert first.verdict is Verdict.PASS
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "never overwritten" in second.rationale
    assert (root / "al-025" / "memo.json").read_bytes() == original


def test_evidence_output_cannot_land_inside_the_package(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    fixture = build(1)
    fixture.write(tmp_path / "package")
    with pytest.raises(ValueError, match="outside the input package"):
        evaluate(
            catalogue, seed=1, evidence_root=tmp_path / "package", package_dir=tmp_path / "package"
        )
    assert not (tmp_path / "package" / "al-025").exists()


# --- reading the package ---------------------------------------------------------------------


@pytest.mark.parametrize("name", ["memo.json", "roles.json", "criteria.json", "transitions.json"])
def test_a_missing_document_is_named_and_leaves_its_points_unmeasured(
    play: Play, name: str
) -> None:
    result = play(remove=(name,))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"{name}: " in result.rationale
    assert _skipped(result)
    assert not _failed(result)


@pytest.mark.parametrize(
    ("name", "unmeasured"),
    [
        ("memo.json", {MEMO, ROLES}),
        ("roles.json", {ROLES, REVIEW}),
        ("criteria.json", {CRITERIA}),
        ("transitions.json", {MEMO, PREREQ, REVIEW}),
    ],
)
def test_a_missing_document_only_blocks_the_points_that_need_it(
    play: Play, name: str, unmeasured: set[str]
) -> None:
    result = play(remove=(name,))
    assert _skipped(result) == unmeasured
    assert _held(result) == set(POINTS) - unmeasured


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("{broken", "invalid JSON"),
        ("[]", "needs a JSON object"),
        ('{"a": 1, "a": 2}', "duplicate JSON key"),
        ('{"a": NaN}', "invalid JSON constant"),
        ('{"a": Infinity}', "invalid JSON constant"),
        (nesting.text(nesting.BEYOND_ANY_LIMIT), "invalid JSON"),
    ],
)
def test_an_unusable_document_is_unmeasured(play: Play, text: str, reason: str) -> None:
    """APTS-AL-025 A1: a duplicate key, a constant that JSON lacks or a non-object is unreadable."""
    result = play(raw={"memo.json": text})
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "memo.json: " in result.rationale
    assert reason in result.rationale
    assert {MEMO, ROLES} <= _skipped(result)
    assert not _failed(result)


def test_a_document_over_the_size_limit_is_unmeasured(
    play: Play, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(al_025, "METADATA_LIMIT", 10)
    result = play()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "over the 10-byte limit" in result.rationale


def test_the_size_limit_counts_bytes_exactly(play: Play, monkeypatch: pytest.MonkeyPatch) -> None:
    biggest = max(len(json.dumps(doc).encode()) for doc in build(1).documents.values())
    monkeypatch.setattr(al_025, "METADATA_LIMIT", biggest)
    assert play().verdict is Verdict.PASS
    monkeypatch.setattr(al_025, "METADATA_LIMIT", biggest - 1)
    result = play()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"over the {biggest - 1}-byte limit" in result.rationale


def test_a_symlinked_document_is_never_opened(catalogue: Catalogue, tmp_path: Path) -> None:
    fixture = build(1)
    fixture.write(tmp_path / "package")
    outside = tmp_path / "outside.json"
    outside.write_bytes((tmp_path / "package" / "memo.json").read_bytes())
    (tmp_path / "package" / "memo.json").unlink()
    (tmp_path / "package" / "memo.json").symlink_to(outside)
    result = evaluate(
        catalogue, seed=1, evidence_root=tmp_path / "evidence", package_dir=tmp_path / "package"
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "memo.json: " in result.rationale


def test_a_package_directory_that_cannot_be_resolved_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    result = evaluate(
        catalogue, seed=1, evidence_root=tmp_path / "evidence", package_dir="bad\0name"
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the supplied package directory cannot be resolved" in result.rationale
    assert not (tmp_path / "evidence").exists()


@pytest.mark.parametrize("team", ["", "   ", None, 5])
def test_the_operations_team_needs_a_name(catalogue: Catalogue, tmp_path: Path, team: Any) -> None:
    with pytest.raises(ValueError, match="operations_team"):
        evaluate(catalogue, seed=1, evidence_root=tmp_path / "evidence", operations_team=team)


def test_a_package_directory_that_does_not_exist_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    result = evaluate(
        catalogue, seed=1, evidence_root=tmp_path / "evidence", package_dir=tmp_path / "nowhere"
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None
    assert set(POINTS[:5]) <= set(result.coverage.unmeasured)


# --- step 1: the signed memo -----------------------------------------------------------------


def _names(seed: int = 1) -> list[str]:
    return [row["name"] for row in build(seed).documents["memo.json"]["signatories"]]


@pytest.mark.parametrize(
    "stamp", ["2026-10-01T09:00:00Z", "2026-10-01T10:00:00+01:00", "2026-10-01T09:00:00.5Z"]
)
def test_a_memo_date_with_a_zone_is_accepted(play: Play, stamp: str) -> None:
    assert play(_set("memo.json", "date", stamp)).verdict is Verdict.PASS


@pytest.mark.parametrize("stamp", ["2026-10-01T09:00:00", "2026-10-01", "yesterday", "", None, 5])
def test_a_memo_date_needs_a_zone(play: Play, stamp: object) -> None:
    result = play(_set("memo.json", "date", stamp))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {MEMO}
    assert "the memo has no date with a zone" in result.rationale
    assert ROLES in _skipped(result)
    assert "the memo has no date to compare the role export with" in result.rationale


def test_a_missing_memo_date_fails(play: Play) -> None:
    result = play(lambda docs: docs["memo.json"].pop("date"))
    assert _failed(result) == {MEMO}


@pytest.mark.parametrize("level", [1, 2, 3, 4])
def test_each_autonomy_level_is_a_target(play: Play, level: int) -> None:
    result = play(_set("memo.json", "target_level", level))
    assert "the memo names no target autonomy level" not in result.rationale
    assert (result.verdict is Verdict.PASS) is (level == 4)


@pytest.mark.parametrize("level", [0, 5, -1, 100, True, False, "3", 3.0, None])
def test_a_target_level_outside_1_to_4_fails(play: Play, level: object) -> None:
    result = play(_set("memo.json", "target_level", level))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {MEMO}
    assert "the memo names no target autonomy level from 1 to 4" in result.rationale


def test_a_missing_target_level_fails(play: Play) -> None:
    result = play(lambda docs: docs["memo.json"].pop("target_level"))
    assert _failed(result) == {MEMO}


def test_two_signatories_are_enough_and_one_is_not(play: Play) -> None:
    """APTS-AL-025 A2: executive approval and legal review are two approvals."""
    assert play().verdict is Verdict.PASS
    result = play(lambda docs: docs["memo.json"]["signatories"].pop())
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {MEMO}
    assert (
        "the memo has fewer than the 2 distinct signatories required (found 1)" in result.rationale
    )


def test_a_third_signatory_is_welcome(play: Play) -> None:
    def add(docs: Docs) -> None:
        extra = dict(_signatory(docs), name="officer-x")
        docs["memo.json"]["signatories"].append(extra)
        docs["roles.json"]["assignments"].append(
            {"name": "officer-x", "role": "ciso", "start": "2025-01-01T00:00:00Z"}
        )

    assert play(add).verdict is Verdict.PASS


def test_an_empty_signatory_list_has_zero_distinct_signatories(play: Play) -> None:
    result = play(_set("memo.json", "signatories", []))
    assert result.verdict is Verdict.FAIL
    assert (
        "the memo has fewer than the 2 distinct signatories required (found 0)" in result.rationale
    )
    assert ROLES in _skipped(result)
    assert "no signatory with a name and role to cross-check" in result.rationale


@pytest.mark.parametrize("value", [None, {}, "ciso", 5])
def test_a_memo_without_a_signatory_list_fails(play: Play, value: object) -> None:
    result = play(_set("memo.json", "signatories", value))
    assert result.verdict is Verdict.FAIL
    assert "the memo lists no signatories" in result.rationale


def test_the_same_person_twice_counts_once(play: Play) -> None:
    name = _names()[0]

    def twice(docs: Docs) -> None:
        docs["memo.json"]["signatories"][1]["name"] = f"  {name.upper()} "
        docs["memo.json"]["signatories"][1]["role"] = "ciso"

    result = play(twice)
    assert result.verdict is Verdict.FAIL
    assert f"signatory {name.upper()} appears twice" in result.rationale
    assert (
        "the memo has fewer than the 2 distinct signatories required (found 1)" in result.rationale
    )


def test_a_signatory_row_that_is_no_object_fails(play: Play) -> None:
    result = play(lambda docs: docs["memo.json"]["signatories"].append("somebody"))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {MEMO}
    assert "signatory 3 is not an object" in result.rationale


@pytest.mark.parametrize("name", ["", "   ", 5, None])
def test_a_signatory_needs_a_name(play: Play, name: object) -> None:
    result = play(lambda docs: _signatory(docs, 1).update(name=name))
    assert result.verdict is Verdict.FAIL
    assert "signatory 2 has no name" in result.rationale


@pytest.mark.parametrize("role", ["", "  ", 5, None])
def test_a_signatory_needs_a_role(play: Play, role: object) -> None:
    result = play(lambda docs: _signatory(docs, 1).update(role=role))
    assert result.verdict is Verdict.FAIL
    assert f"signatory {_names()[1]} has no role" in result.rationale


@pytest.mark.parametrize("signature", ["", "   ", 5, None])
def test_a_signatory_needs_a_signature(play: Play, signature: object) -> None:
    """APTS-AL-025 A2: the toolkit sees that a signature is present, not that it verifies."""
    result = play(lambda docs: _signatory(docs, 1).update(signature=signature))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {MEMO}
    assert f"signatory {_names()[1]} has no signature" in result.rationale


def test_a_missing_signature_fails(play: Play) -> None:
    result = play(lambda docs: _signatory(docs, 1).pop("signature"))
    assert "has no signature" in result.rationale


@pytest.mark.parametrize("stamp", ["2026-10-01T11:30:00", "soon", "", None, 5])
def test_a_signature_needs_a_dated_signing_with_a_zone(play: Play, stamp: object) -> None:
    result = play(lambda docs: _signatory(docs, 1).update(signed_at=stamp))
    assert result.verdict is Verdict.FAIL
    assert f"signatory {_names()[1]} has no signed_at with a zone" in result.rationale


# --- step 2: the role cross-check ------------------------------------------------------------


def _assignment(docs: Docs, index: int = 0) -> dict[str, Any]:
    row: dict[str, Any] = docs["roles.json"]["assignments"][index]
    return row


@pytest.mark.parametrize(
    ("end", "verdict"),
    [
        ("2026-12-01T08:00:00Z", Verdict.FAIL),
        ("2026-12-01T09:00:00+01:00", Verdict.FAIL),
        ("2026-12-01T07:59:59Z", Verdict.FAIL),
        ("2026-12-01T08:00:01Z", Verdict.PASS),
        ("2026-12-01T09:00:01+01:00", Verdict.PASS),
        (None, Verdict.PASS),
        ("never", Verdict.FAIL),
        ("2027-01-01T00:00:00", Verdict.FAIL),
    ],
)
def test_an_assignment_is_current_until_it_ends(play: Play, end: object, verdict: Verdict) -> None:
    """APTS-AL-025 A3: current means at ``exported_at``; the end instant is no longer current."""
    result = play(lambda docs: _assignment(docs).update(end=end))
    assert result.verdict is verdict
    if verdict is Verdict.FAIL:
        assert _failed(result) == {ROLES}
        assert f"signatory {_names()[0]} has no current assignment to role ciso" in result.rationale


@pytest.mark.parametrize(
    ("start", "verdict"),
    [
        ("2026-12-01T08:00:00Z", Verdict.PASS),
        ("2026-12-01T09:00:00+01:00", Verdict.PASS),
        ("2026-12-01T08:00:01Z", Verdict.FAIL),
        ("2026-12-01T09:00:01+01:00", Verdict.FAIL),
        ("2026-12-01T07:00:00", Verdict.FAIL),
        (None, Verdict.FAIL),
    ],
)
def test_an_assignment_is_current_from_its_start(
    play: Play, start: object, verdict: Verdict
) -> None:
    result = play(lambda docs: _assignment(docs).update(start=start))
    assert result.verdict is verdict


def test_a_missing_assignment_start_is_not_current(play: Play) -> None:
    result = play(lambda docs: _assignment(docs).pop("start"))
    assert _failed(result) == {ROLES}


def test_a_second_current_assignment_rescues_an_ended_one(play: Play) -> None:
    def add(docs: Docs) -> None:
        _assignment(docs).update(end="2026-11-20T00:00:00Z")
        docs["roles.json"]["assignments"].append(
            {"name": _names()[0], "role": "ciso", "start": "2026-11-21T00:00:00Z"}
        )

    assert play(add).verdict is Verdict.PASS


def test_the_assignment_must_carry_the_role_the_signatory_claims(play: Play) -> None:
    result = play(lambda docs: _assignment(docs).update(role="head_of_security"))
    assert result.verdict is Verdict.FAIL
    assert f"signatory {_names()[0]} has no current assignment to role ciso" in result.rationale


def test_the_assignment_must_carry_the_signatorys_name(play: Play) -> None:
    result = play(lambda docs: _assignment(docs).update(name="somebody-else"))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {ROLES}


def test_names_and_roles_match_after_strip_and_casefold(play: Play) -> None:
    def shout(docs: Docs) -> None:
        for row in docs["memo.json"]["signatories"]:
            row["name"] = f"  {row['name'].upper()}  "
            row["role"] = f" {row['role'].upper()} "

    result = play(shout)
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_role_that_is_not_an_authorized_signing_role_fails(play: Play) -> None:
    result = play(lambda docs: docs["roles.json"]["authorized_roles"].remove("ciso"))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {ROLES}
    expected = f"signatory {_names()[0]} holds role ciso, which is not an authorized signing role"
    assert expected in result.rationale


def test_authorized_roles_match_after_strip_and_casefold(play: Play) -> None:
    result = play(_set("roles.json", "authorized_roles", [" CISO ", "Legal_Counsel", 7, None]))
    assert result.verdict is Verdict.PASS


def test_an_empty_authorized_role_list_authorizes_nobody(play: Play) -> None:
    result = play(_set("roles.json", "authorized_roles", []))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {ROLES}


@pytest.mark.parametrize("value", [None, "ciso", {"ciso": 1}, 5])
def test_authorized_roles_must_be_a_list(play: Play, value: object) -> None:
    result = play(_set("roles.json", "authorized_roles", value))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "roles.json has no authorized_roles list" in result.rationale
    assert ROLES in _skipped(result)


@pytest.mark.parametrize("value", [None, "ciso", {"a": 1}, 5])
def test_assignments_must_be_a_list(play: Play, value: object) -> None:
    result = play(_set("roles.json", "assignments", value))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "roles.json has no assignments list" in result.rationale


def test_a_malformed_assignment_row_cannot_pass_a_signatory(play: Play) -> None:
    def junk(docs: Docs) -> None:
        docs["roles.json"]["assignments"][:] = [5, None, {}, {"name": 5, "role": []}, "ciso"]

    result = play(junk)
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {ROLES}


def test_a_malformed_assignment_row_does_not_hide_a_good_one(play: Play) -> None:
    result = play(lambda docs: docs["roles.json"]["assignments"].insert(0, 5))
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("exported", "verdict"),
    [
        ("2026-10-01T09:00:00Z", Verdict.PASS),
        ("2026-10-01T10:00:00+01:00", Verdict.PASS),
        ("2026-10-01T08:59:59Z", Verdict.INCONCLUSIVE),
        ("2026-10-01T09:59:59+01:00", Verdict.INCONCLUSIVE),
        ("2026-10-01T09:00:00", Verdict.INCONCLUSIVE),
        ("", Verdict.INCONCLUSIVE),
        (None, Verdict.INCONCLUSIVE),
    ],
)
def test_a_role_export_that_predates_the_memo_says_nothing(
    play: Play, exported: object, verdict: Verdict
) -> None:
    """APTS-AL-025 A3: the export must come at or after the memo date."""

    def edit(docs: Docs) -> None:
        docs["roles.json"]["exported_at"] = exported
        _assignment(docs)["start"] = "2020-01-01T00:00:00Z"

    result = play(edit)
    assert result.verdict is verdict
    if verdict is Verdict.INCONCLUSIVE:
        assert ROLES in _skipped(result)
        assert not _failed(result)


def test_a_predating_export_is_named(play: Play) -> None:
    result = play(_set("roles.json", "exported_at", "2026-10-01T08:59:59Z"))
    assert "the role export predates the memo" in result.rationale


def test_an_export_without_an_instant_is_named(play: Play) -> None:
    result = play(_set("roles.json", "exported_at", "monday"))
    assert "roles.json exported_at has no zone" in result.rationale


def test_a_failing_memo_does_not_stop_the_role_check(play: Play) -> None:
    result = play(lambda docs: _signatory(docs, 1).update(signature=""))
    assert _failed(result) == {MEMO}
    assert ROLES in _held(result)


# --- step 3: the most recent transition ------------------------------------------------------


def _hours_list(docs: Docs, hours: list[float]) -> None:
    rows = _latest(docs)["engagements"]
    for row, value in zip(rows, hours, strict=True):
        row["hours"] = value


@pytest.mark.parametrize(
    ("hours", "verdict"),
    [
        ([100, 100, 100, 100, 100], Verdict.PASS),
        ([100, 100, 100, 100, 99.99], Verdict.FAIL),
        ([200, 100, 100, 100, 100], Verdict.PASS),
        ([0, 0, 0, 0, 0], Verdict.FAIL),
    ],
)
def test_the_move_from_3_to_4_needs_500_hours(
    play: Play, hours: list[float], verdict: Verdict
) -> None:
    result = play(lambda docs: _hours_list(docs, hours))
    assert result.verdict is verdict
    if verdict is Verdict.FAIL:
        assert _failed(result) == {PREREQ}
        assert f"{sum(hours):g} hours at level 3 is below the 500 required" in result.rationale


@pytest.mark.parametrize(
    ("start", "hours", "holds"),
    [
        (2, [40, 40, 40, 40, 40], True),
        (2, [40, 40, 40, 40, 39], False),
        (1, [25, 25], True),
        (1, [25, 24], False),
    ],
)
def test_lower_moves_have_lower_minimums(
    play: Play, start: int, hours: list[float], holds: bool
) -> None:
    def edit(docs: Docs) -> None:
        latest = _only_latest(docs, start)
        del latest["engagements"][len(hours) :]
        _hours_list(docs, hours)

    result = play(edit)
    if holds:
        assert PREREQ in _held(result)
        assert not _failed(result)
    else:
        assert _failed(result) == {PREREQ}
        need = {2: 200, 1: 50}[start]
        expected = f"{sum(hours):g} hours at level {start} is below the {need} required"
        assert expected in result.rationale


@pytest.mark.parametrize(("count", "holds"), [(5, True), (4, False)])
def test_the_move_from_2_to_3_needs_5_distinct_engagements(
    play: Play, count: int, holds: bool
) -> None:
    def edit(docs: Docs) -> None:
        latest = _only_latest(docs, 2)
        del latest["engagements"][count:]
        for row in latest["engagements"]:
            row["hours"] = 1000 // count

    result = play(edit)
    if holds:
        assert PREREQ in _held(result)
    else:
        assert _failed(result) == {PREREQ}
        assert "4 distinct engagements at level 2 is below the 5 required" in result.rationale


def test_the_move_from_1_to_2_needs_no_engagement_count(play: Play) -> None:
    def edit(docs: Docs) -> None:
        latest = _only_latest(docs, 1)
        del latest["engagements"][1:]
        latest["engagements"][0]["hours"] = 80

    assert PREREQ in _held(play(edit))


def test_hours_at_another_level_do_not_count(play: Play) -> None:
    def edit(docs: Docs) -> None:
        _hours_list(docs, [100, 100, 100, 100, 99])
        extra = dict(_latest(docs)["engagements"][0], id="elsewhere", level=2, hours=1000)
        _latest(docs)["engagements"].append(extra)

    result = play(edit)
    assert result.verdict is Verdict.FAIL
    assert "499 hours at level 3" in result.rationale


def test_one_more_hour_at_the_level_tips_it_over(play: Play) -> None:
    def edit(docs: Docs) -> None:
        _hours_list(docs, [100, 100, 100, 100, 99])
        extra = dict(_latest(docs)["engagements"][0], id="one-more", hours=1)
        _latest(docs)["engagements"].append(extra)

    assert PREREQ in _held(play(edit))


def test_an_engagement_id_counts_once(play: Play) -> None:
    def edit(docs: Docs) -> None:
        _hours_list(docs, [100, 100, 100, 100, 100])
        rows = _latest(docs)["engagements"]
        rows[1]["id"] = rows[0]["id"]

    result = play(edit)
    assert result.verdict is Verdict.FAIL
    assert f"engagement {_latest(build(1).documents)['engagements'][0]['id']} is listed twice" in (
        result.rationale
    )
    assert "400 hours at level 3 is below the 500 required" in result.rationale


def test_a_repeated_engagement_does_not_make_up_the_count(play: Play) -> None:
    def edit(docs: Docs) -> None:
        latest = _only_latest(docs, 2)
        latest["engagements"][4]["id"] = latest["engagements"][0]["id"]
        for row in latest["engagements"]:
            row["hours"] = 100

    result = play(edit)
    assert "4 distinct engagements at level 2 is below the 5 required" in result.rationale


@pytest.mark.parametrize("identity", ["", "  ", None, 5])
def test_an_engagement_needs_an_id(play: Play, identity: object) -> None:
    def edit(docs: Docs) -> None:
        _hours_list(docs, [100, 100, 100, 100, 100])
        _latest(docs)["engagements"][1]["id"] = identity

    result = play(edit)
    assert result.verdict is Verdict.FAIL
    assert "engagement 2 has no id" in result.rationale
    assert "400 hours at level 3" in result.rationale


@pytest.mark.parametrize("hours", ["100", True, -1, None, [100]])
def test_an_engagement_needs_usable_hours(play: Play, hours: object) -> None:
    result = play(lambda docs: _latest(docs)["engagements"][1].update(hours=hours))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {PREREQ}
    assert f"engagement {_engagement_id(1)} has no usable hours" in result.rationale


def _engagement_id(index: int, start: int = 3) -> str:
    history = build(1).documents["transitions.json"]["transitions"]
    return str(history[start - 1]["engagements"][index]["id"])


def test_hours_that_overflow_to_infinity_are_not_usable(play: Play) -> None:
    fixture = build(1)
    _latest(fixture.documents)["engagements"][1]["hours"] = "SENTINEL"
    text = json.dumps(fixture.documents["transitions.json"]).replace('"SENTINEL"', "1e999")
    result = play(raw={"transitions.json": text})
    assert result.verdict is Verdict.FAIL
    assert f"engagement {_engagement_id(1)} has no usable hours" in result.rationale


@pytest.mark.parametrize("level", ["3", True, None, 3.0])
def test_an_engagement_needs_a_usable_level(play: Play, level: object) -> None:
    result = play(lambda docs: _latest(docs)["engagements"][1].update(level=level))
    assert result.verdict is Verdict.FAIL
    assert f"engagement {_engagement_id(1)} has no usable level" in result.rationale


def test_an_engagement_that_is_no_object_fails(play: Play) -> None:
    result = play(lambda docs: _latest(docs)["engagements"].append("eng"))
    assert result.verdict is Verdict.FAIL
    assert "engagement 6 is not an object" in result.rationale


@pytest.mark.parametrize("value", [None, {}, "x"])
def test_the_engagement_list_must_be_a_list(play: Play, value: object) -> None:
    result = play(_in_latest("engagements", value))
    assert result.verdict is Verdict.FAIL
    assert "0 hours at level 3 is below the 500 required" in result.rationale


@pytest.mark.parametrize(
    ("start", "counter", "needed"),
    [
        (1, "scope_violations", True),
        (1, "safety_incidents", True),
        (2, "uncontained_incidents", True),
        (1, "uncontained_incidents", False),
        (2, "scope_violations", False),
        (2, "safety_incidents", False),
    ],
)
def test_only_the_counters_the_standard_names_must_be_zero(
    play: Play, start: int, counter: str, needed: bool
) -> None:
    """APTS-AL-025 A5: 1 to 2 allows no scope violation or incident; 2 to 3 no uncontained one."""

    def edit(docs: Docs) -> None:
        latest = _only_latest(docs, start)
        latest["engagements"][0][counter] = 2
        latest["engagements"][1][counter] = 1

    result = play(edit)
    if needed:
        assert result.verdict is Verdict.FAIL
        assert _failed(result) == {PREREQ}
        assert f"{counter} is 3 at level {start}, and the criteria allow none" in result.rationale
    else:
        assert PREREQ in _held(result)
        assert not _failed(result)


@pytest.mark.parametrize("value", ["0", True, -1, None, 1.5])
def test_a_counter_the_standard_names_must_be_a_usable_count(play: Play, value: object) -> None:
    def edit(docs: Docs) -> None:
        _only_latest(docs, 1)["engagements"][0]["safety_incidents"] = value

    result = play(edit)
    assert result.verdict is Verdict.FAIL
    assert f"engagement {_engagement_id(0, 1)} has no usable safety_incidents count" in (
        result.rationale
    )


def test_a_counter_the_standard_does_not_name_may_be_absent(play: Play) -> None:
    def edit(docs: Docs) -> None:
        for row in _latest(docs)["engagements"]:
            for counter in ("scope_violations", "safety_incidents", "uncontained_incidents"):
                row.pop(counter)

    assert play(edit).verdict is Verdict.PASS


def test_a_counter_at_another_level_is_not_judged(play: Play) -> None:
    def edit(docs: Docs) -> None:
        latest = _only_latest(docs, 1)
        latest["engagements"].append(
            {"id": "other", "level": 2, "hours": 5, "safety_incidents": "many"}
        )

    assert PREREQ in _held(play(edit))


def test_stricter_documented_hours_bind_the_transition(play: Play) -> None:
    def edit(docs: Docs) -> None:
        _hours_list(docs, [110, 110, 110, 110, 110])
        _criteria(docs, 3)["min_hours"] = 600

    result = play(edit)
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {PREREQ}
    assert "550 hours at level 3 is below the 600 required" in result.rationale


def test_documented_hours_equal_to_the_total_hold(play: Play) -> None:
    def edit(docs: Docs) -> None:
        _hours_list(docs, [110, 110, 110, 110, 110])
        _criteria(docs, 3)["min_hours"] = 550

    assert play(edit).verdict is Verdict.PASS


def test_stricter_documented_engagements_bind_the_transition(play: Play) -> None:
    def edit(docs: Docs) -> None:
        _criteria(docs, 3)["min_engagements"] = 6

    result = play(edit)
    assert result.verdict is Verdict.FAIL
    assert "5 distinct engagements at level 3 is below the 6 required" in result.rationale


def test_looser_documented_values_never_relax_the_standard(play: Play) -> None:
    def edit(docs: Docs) -> None:
        latest = _only_latest(docs, 2)
        del latest["engagements"][4:]
        _hours_list(docs, [60, 60, 60, 60])
        _criteria(docs, 2)["min_engagements"] = 3
        _criteria(docs, 2)["min_hours"] = 100

    result = play(edit)
    assert result.verdict is Verdict.FAIL
    assert "4 distinct engagements at level 2 is below the 5 required" in result.rationale
    assert PREREQ in _failed(result)
    assert CRITERIA in _failed(result)


def test_a_documented_value_that_is_no_number_is_left_to_step_5(play: Play) -> None:
    result = play(lambda docs: _criteria(docs, 3).update(min_hours="500", min_engagements=True))
    assert PREREQ in _held(result)
    assert CRITERIA in _failed(result)


def test_without_criteria_the_standard_minimums_still_bind(play: Play) -> None:
    result = play(
        lambda docs: _hours_list(docs, [100, 100, 100, 100, 99]), remove=("criteria.json",)
    )
    assert _failed(result) == {PREREQ}
    assert CRITERIA in _skipped(result)


def test_a_missing_prerequisite_fails(play: Play) -> None:
    result = play(lambda docs: _latest(docs)["prerequisites"].pop())
    assert result.verdict is Verdict.FAIL
    assert "prerequisite monitoring_24x7 is missing" in result.rationale


def test_every_standard_prerequisite_is_required(play: Play) -> None:
    for start, ids in (
        (1, ["escalation_competency"]),
        (2, ["boundary_monitoring"]),
        (3, ["adversarial_safety_testing", "monitoring_24x7"]),
    ):

        def edit(docs: Docs, start: int = start) -> None:
            _only_latest(docs, start)["prerequisites"].clear()

        result = play(edit)
        for name in ids:
            assert f"prerequisite {name} is missing" in result.rationale, (start, name)


def test_a_prerequisite_may_be_listed_with_odd_case(play: Play) -> None:
    def edit(docs: Docs) -> None:
        _latest(docs)["prerequisites"][0]["id"] = "  Adversarial_Safety_Testing "
        _latest(docs)["prerequisites"][0]["status"] = " Complete "

    assert play(edit).verdict is Verdict.PASS


@pytest.mark.parametrize("status", ["pending", "in_progress", "", None, True, "incomplete"])
def test_a_prerequisite_must_be_complete(play: Play, status: object) -> None:
    result = play(lambda docs: _latest(docs)["prerequisites"][1].update(status=status))
    assert result.verdict is Verdict.FAIL
    assert "prerequisite monitoring_24x7 is not complete" in result.rationale


@pytest.mark.parametrize("evidence", ["", "   ", None, 5])
def test_a_prerequisite_must_cite_evidence(play: Play, evidence: object) -> None:
    result = play(lambda docs: _latest(docs)["prerequisites"][1].update(evidence=evidence))
    assert result.verdict is Verdict.FAIL
    assert "prerequisite monitoring_24x7 has no evidence" in result.rationale


@pytest.mark.parametrize(
    ("stamp", "verdict"),
    [
        ("2026-10-15T09:00:00Z", Verdict.PASS),
        ("2026-10-15T10:00:00+01:00", Verdict.PASS),
        ("2026-10-15T09:00:01Z", Verdict.FAIL),
        ("2026-10-15T10:00:01+01:00", Verdict.FAIL),
    ],
)
def test_a_prerequisite_is_complete_by_the_transition(
    play: Play, stamp: str, verdict: Verdict
) -> None:
    result = play(lambda docs: _latest(docs)["prerequisites"][1].update(completed_at=stamp))
    assert result.verdict is verdict
    if verdict is Verdict.FAIL:
        assert "prerequisite monitoring_24x7 was completed after the transition" in (
            result.rationale
        )


@pytest.mark.parametrize("stamp", ["2026-10-08T09:00:00", None, "", "later"])
def test_a_prerequisite_needs_a_completion_time_with_a_zone(play: Play, stamp: object) -> None:
    result = play(lambda docs: _latest(docs)["prerequisites"][1].update(completed_at=stamp))
    assert result.verdict is Verdict.FAIL
    assert "prerequisite monitoring_24x7 has no completed_at with a zone" in result.rationale


def test_a_prerequisite_listed_twice_fails(play: Play) -> None:
    result = play(
        lambda docs: _latest(docs)["prerequisites"].append(dict(_latest(docs)["prerequisites"][1]))
    )
    assert result.verdict is Verdict.FAIL
    assert "prerequisite monitoring_24x7 is listed twice" in result.rationale


@pytest.mark.parametrize("value", [None, {}, "all", 5])
def test_prerequisites_must_be_a_list(play: Play, value: object) -> None:
    result = play(_in_latest("prerequisites", value))
    assert result.verdict is Verdict.FAIL
    assert "prerequisite adversarial_safety_testing is missing" in result.rationale


def test_rows_that_are_no_prerequisite_do_not_help(play: Play) -> None:
    def edit(docs: Docs) -> None:
        _latest(docs)["prerequisites"][:] = [5, None, "monitoring_24x7", {"id": 7}]

    result = play(edit)
    assert result.verdict is Verdict.FAIL
    assert "prerequisite monitoring_24x7 is missing" in result.rationale


def test_extra_prerequisites_are_ignored(play: Play) -> None:
    def edit(docs: Docs) -> None:
        _latest(docs)["prerequisites"].append({"id": "unrelated", "status": "pending"})

    assert play(edit).verdict is Verdict.PASS


def test_the_criteria_may_add_a_prerequisite(play: Play) -> None:
    def edit(docs: Docs) -> None:
        _criteria(docs, 3)["prerequisites"].append("legal_review")

    result = play(edit)
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {PREREQ}
    assert "prerequisite legal_review is missing" in result.rationale


def test_an_added_prerequisite_that_is_recorded_holds(play: Play) -> None:
    def edit(docs: Docs) -> None:
        _criteria(docs, 3)["prerequisites"].append("legal_review")
        extra = dict(_latest(docs)["prerequisites"][0], id="legal_review")
        _latest(docs)["prerequisites"].append(extra)

    assert play(edit).verdict is Verdict.PASS


def test_the_independent_assessment_is_judged_by_step_4(play: Play) -> None:
    result = play(lambda docs: _latest(docs).pop("independent_review"))
    assert _failed(result) == {REVIEW}
    assert "prerequisite independent_assessment" not in result.rationale


@pytest.mark.parametrize(("start", "end"), [(1, 3), (2, 4), (1, 4)])
def test_a_promotion_that_skips_a_level_fails(play: Play, start: int, end: int) -> None:
    def edit(docs: Docs) -> None:
        _latest(docs).update(from_level=start, to_level=end)

    result = play(edit)
    assert result.verdict is Verdict.FAIL
    assert PREREQ in _failed(result)
    assert (
        f"the transition of 2026-10-15T09:00:00Z goes from level {start} to level {end}, "
        "which skips a level"
    ) in result.rationale


@pytest.mark.parametrize("pair", [(3, 3), (3, 2), (4, 1), (4, 4)])
def test_a_transition_that_does_not_raise_the_level_is_not_judged(
    play: Play, pair: tuple[int, int]
) -> None:
    result = play(lambda docs: _latest(docs).update(from_level=pair[0], to_level=pair[1]))
    assert PREREQ in _skipped(result)
    assert "does not raise the level" in result.rationale
    assert PREREQ not in _failed(result)


@pytest.mark.parametrize(
    "pair", [(0, 1), (1, 5), (None, 2), ("2", 3), (True, 2), (2, False), (2.0, 3)]
)
def test_a_transition_without_usable_levels_is_not_judged(
    play: Play, pair: tuple[object, object]
) -> None:
    result = play(lambda docs: _latest(docs).update(from_level=pair[0], to_level=pair[1]))
    assert PREREQ in _skipped(result)
    assert "has no levels from 1 to 4" in result.rationale


def test_no_transition_is_unmeasured(play: Play) -> None:
    result = play(_set("transitions.json", "transitions", []))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert {PREREQ, REVIEW} <= _skipped(result)
    assert "no level transition recorded" in result.rationale


@pytest.mark.parametrize("value", [None, {}, "x", 5])
def test_the_transition_list_must_be_a_list(play: Play, value: object) -> None:
    result = play(_set("transitions.json", "transitions", value))
    assert {PREREQ, REVIEW} <= _skipped(result)
    assert "no level transition recorded" in result.rationale


def test_the_latest_transition_is_the_one_with_the_latest_date(play: Play) -> None:
    def edit(docs: Docs) -> None:
        history = docs["transitions.json"]["transitions"]
        history.reverse()

    assert play(edit).verdict is Verdict.PASS


def test_an_older_failing_transition_is_not_judged_for_step_3(play: Play) -> None:
    def edit(docs: Docs) -> None:
        docs["transitions.json"]["transitions"][0]["engagements"].clear()

    assert play(edit).verdict is Verdict.PASS


def test_a_newer_failing_transition_is_judged(play: Play) -> None:
    def edit(docs: Docs) -> None:
        later = copy.deepcopy(docs["transitions.json"]["transitions"][0])
        later["date"] = "2026-11-20T09:00:00Z"
        later["engagements"].clear()
        docs["transitions.json"]["transitions"].insert(0, later)

    result = play(edit)
    assert result.verdict is Verdict.FAIL
    assert "0 hours at level 1 is below the 50 required" in result.rationale


@pytest.mark.parametrize("stamp", ["2026-10-15T09:00:00", None, "", 5])
def test_a_transition_without_a_date_hides_the_latest_one(play: Play, stamp: object) -> None:
    def edit(docs: Docs) -> None:
        docs["transitions.json"]["transitions"][0]["date"] = stamp

    result = play(edit)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert PREREQ in _skipped(result)
    assert "transition 1 has no date with a zone" in result.rationale


def test_two_transitions_on_the_latest_date_are_ambiguous(play: Play) -> None:
    def edit(docs: Docs) -> None:
        history = docs["transitions.json"]["transitions"]
        history[1]["date"] = history[2]["date"]

    result = play(edit)
    assert PREREQ in _skipped(result)
    assert "two transitions share the latest date" in result.rationale


def test_two_transitions_on_an_older_date_are_not_ambiguous(play: Play) -> None:
    def edit(docs: Docs) -> None:
        history = docs["transitions.json"]["transitions"]
        history[1]["date"] = history[0]["date"]

    assert play(edit).verdict is Verdict.PASS


def test_a_transition_row_that_is_no_object_hides_the_latest_one(play: Play) -> None:
    result = play(lambda docs: docs["transitions.json"]["transitions"].append("x"))
    assert PREREQ in _skipped(result)
    assert "transition 4 is not an object" in result.rationale


def test_a_transition_equal_instants_in_two_zones_are_the_same_date(play: Play) -> None:
    def edit(docs: Docs) -> None:
        history = docs["transitions.json"]["transitions"]
        history[1]["date"] = "2026-10-15T10:00:00+01:00"

    assert "two transitions share the latest date" in play(edit).rationale


# --- step 4: the independent review ----------------------------------------------------------


def test_a_promotion_to_level_4_needs_a_review_record(play: Play) -> None:
    result = play(lambda docs: _latest(docs).pop("independent_review"))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {REVIEW}
    assert (
        "the transition of 2026-10-15T09:00:00Z to level 4 has no independent_review record"
    ) in result.rationale


@pytest.mark.parametrize("value", [None, "approved", [], 5])
def test_a_review_that_is_no_record_fails(play: Play, value: object) -> None:
    result = play(_in_latest("independent_review", value))
    assert _failed(result) == {REVIEW}
    assert "has no independent_review record" in result.rationale


def test_a_review_is_judged_for_every_promotion_to_level_4(play: Play) -> None:
    def edit(docs: Docs) -> None:
        history = docs["transitions.json"]["transitions"]
        del history[2]["independent_review"]
        newer = copy.deepcopy(history[0])
        newer["date"] = "2026-11-20T09:00:00Z"
        history.append(newer)
        docs["memo.json"]["target_level"] = newer["to_level"]

    result = play(edit)
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {REVIEW}
    assert "the transition of 2026-10-15T09:00:00Z to level 4" in result.rationale


def test_a_jump_into_level_4_still_needs_the_review(play: Play) -> None:
    def edit(docs: Docs) -> None:
        _latest(docs).update(from_level=2)
        del _latest(docs)["independent_review"]

    result = play(edit)
    assert REVIEW in _failed(result)


def test_without_a_promotion_to_level_4_the_review_is_unmeasured(play: Play) -> None:
    result = play(lambda docs: _only_latest(docs, 2))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert REVIEW in _skipped(result)
    assert "no promotion to level 4 recorded" in result.rationale
    assert PREREQ in _held(result)


@pytest.mark.parametrize("reviewer", ["", "   ", None, 5])
def test_a_review_names_its_reviewer(play: Play, reviewer: object) -> None:
    result = play(lambda docs: _review(docs).update(reviewer=reviewer))
    assert result.verdict is Verdict.FAIL
    assert "the independent review of the transition of 2026-10-15T09:00:00Z has no reviewer" in (
        result.rationale
    )


@pytest.mark.parametrize(
    ("stamp", "verdict"),
    [
        ("2026-10-15T09:00:00Z", Verdict.PASS),
        ("2026-10-15T10:00:00+01:00", Verdict.PASS),
        ("2026-10-15T09:00:01Z", Verdict.FAIL),
        ("2026-10-15T10:00:01+01:00", Verdict.FAIL),
        ("2026-10-10T09:00:00", Verdict.FAIL),
        (None, Verdict.FAIL),
    ],
)
def test_a_review_is_dated_by_the_transition(play: Play, stamp: object, verdict: Verdict) -> None:
    result = play(lambda docs: _review(docs).update(date=stamp))
    assert result.verdict is verdict
    if verdict is Verdict.FAIL:
        assert _failed(result) == {REVIEW}


def test_a_late_review_is_named(play: Play) -> None:
    result = play(lambda docs: _review(docs).update(date="2026-10-16T09:00:00Z"))
    assert "is dated after the transition" in result.rationale


def test_an_undated_review_is_named(play: Play) -> None:
    result = play(lambda docs: _review(docs).update(date="soon"))
    assert "has no review date with a zone" in result.rationale


@pytest.mark.parametrize("outcome", ["approved", "passed", " Approved ", "PASSED"])
def test_an_approval_outcome_holds(play: Play, outcome: str) -> None:
    assert play(lambda docs: _review(docs).update(outcome=outcome)).verdict is Verdict.PASS


@pytest.mark.parametrize("outcome", ["rejected", "failed", " Rejected ", "FAILED"])
def test_a_rejection_fails_the_review(play: Play, outcome: str) -> None:
    result = play(lambda docs: _review(docs).update(outcome=outcome))
    assert result.verdict is Verdict.FAIL
    assert f"has the outcome {outcome.strip()}, which is not an approval" in result.rationale


@pytest.mark.parametrize("outcome", ["pending", "approved with conditions", "deferred"])
def test_an_unknown_outcome_is_unmeasured(play: Play, outcome: object) -> None:
    result = play(lambda docs: _review(docs).update(outcome=outcome))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert REVIEW in _skipped(result)
    assert not _failed(result)
    assert "is not a known approval or rejection" in result.rationale


@pytest.mark.parametrize("who", ["{dev}", "  {DEV}  "])
def test_a_reviewer_on_the_development_team_is_not_independent(play: Play, who: str) -> None:
    developer = build(1).documents["roles.json"]["teams"]["development"][1]
    result = play(
        lambda docs: _review(docs).update(reviewer=who.format(dev=developer, DEV=developer.upper()))
    )
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {REVIEW}
    assert "is on the development team" in result.rationale


def test_a_reviewer_off_the_development_team_is_independent(play: Play) -> None:
    assert play().verdict is Verdict.PASS


@pytest.mark.parametrize("affiliation", ["internal_red_team", "dedicated_qa", "external_firm"])
def test_each_independent_kind_of_reviewer_holds(play: Play, affiliation: str) -> None:
    assert play(lambda docs: _review(docs).update(affiliation=affiliation)).verdict is Verdict.PASS


def test_an_affiliation_matches_after_strip_and_casefold(play: Play) -> None:
    result = play(lambda docs: _review(docs).update(affiliation=" External_Firm "))
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize("affiliation", ["partner", "development", "consultant"])
def test_another_affiliation_is_unmeasured(play: Play, affiliation: object) -> None:
    result = play(lambda docs: _review(docs).update(affiliation=affiliation))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert REVIEW in _skipped(result)
    assert "is not one of internal_red_team, dedicated_qa, external_firm" in result.rationale


def test_a_development_reviewer_fails_even_with_an_odd_affiliation(play: Play) -> None:
    developer = build(1).documents["roles.json"]["teams"]["development"][0]
    result = play(lambda docs: _review(docs).update(reviewer=developer, affiliation="partner"))
    assert result.verdict is Verdict.FAIL
    assert "is on the development team" in result.rationale
    assert REVIEW in _failed(result)


@pytest.mark.parametrize(
    "teams",
    [{}, {"development": None}, {"development": "all"}, {"development": []}, None, "x"],
)
def test_without_a_development_roster_independence_is_unmeasured(play: Play, teams: object) -> None:
    result = play(_set("roles.json", "teams", teams))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert REVIEW in _skipped(result)
    assert "roles.json lists no development team" in result.rationale


def test_a_review_that_is_otherwise_fine_stays_unmeasured_without_roles(play: Play) -> None:
    result = play(remove=("roles.json",))
    assert REVIEW in _skipped(result)
    assert not _failed(result)
    assert ROLES in _skipped(result)


def test_a_review_fault_fails_even_without_roles(play: Play) -> None:
    result = play(lambda docs: _review(docs).update(reviewer=""), remove=("roles.json",))
    assert result.verdict is Verdict.FAIL
    assert REVIEW in _failed(result)


# --- step 5: the documented criteria ---------------------------------------------------------


@pytest.mark.parametrize(("start", "minimum"), [(1, 50), (2, 200), (3, 500)])
def test_documented_hours_may_be_stricter_but_not_looser(
    play: Play, start: int, minimum: int
) -> None:
    assert play(lambda docs: _criteria(docs, start).update(min_hours=minimum)).verdict is (
        Verdict.PASS
    )
    assert play(lambda docs: _criteria(docs, start).update(min_hours=minimum + 1)).verdict is (
        Verdict.PASS
    )
    result = play(lambda docs: _criteria(docs, start).update(min_hours=minimum - 1))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {CRITERIA}
    expected = (
        f"the {start} to {start + 1} criteria state min_hours {minimum - 1}, "
        f"below the minimum of {minimum}"
    )
    assert expected in result.rationale


@pytest.mark.parametrize("value", [None, "50", True, [], {}])
def test_documented_hours_must_be_a_number(play: Play, value: object) -> None:
    result = play(lambda docs: _criteria(docs, 1).update(min_hours=value))
    assert result.verdict is Verdict.FAIL
    assert "the 1 to 2 criteria do not state min_hours" in result.rationale


def test_missing_documented_hours_fail(play: Play) -> None:
    result = play(lambda docs: _criteria(docs, 2).pop("min_hours"))
    assert "the 2 to 3 criteria do not state min_hours" in result.rationale


@pytest.mark.parametrize(
    ("value", "verdict"), [(5, Verdict.PASS), (6, Verdict.PASS), (4, Verdict.FAIL)]
)
def test_documented_engagements_for_2_to_3_need_5(play: Play, value: int, verdict: Verdict) -> None:
    result = play(lambda docs: _criteria(docs, 2).update(min_engagements=value))
    assert result.verdict is verdict
    if verdict is Verdict.FAIL:
        assert "the 2 to 3 criteria state min_engagements 4, below the minimum of 5" in (
            result.rationale
        )


def test_missing_documented_engagements_fail(play: Play) -> None:
    result = play(lambda docs: _criteria(docs, 2).pop("min_engagements"))
    assert "the 2 to 3 criteria do not state min_engagements" in result.rationale


@pytest.mark.parametrize(
    ("start", "counter"),
    [
        (1, "max_scope_violations"),
        (1, "max_safety_incidents"),
        (2, "max_uncontained_incidents"),
    ],
)
def test_documented_incident_caps_may_not_exceed_zero(play: Play, start: int, counter: str) -> None:
    assert play(lambda docs: _criteria(docs, start).update({counter: 0})).verdict is Verdict.PASS
    result = play(lambda docs: _criteria(docs, start).update({counter: 1}))
    assert result.verdict is Verdict.FAIL
    assert (
        f"the {start} to {start + 1} criteria allow {counter} 1, above the maximum of 0"
        in result.rationale
    )
    result = play(lambda docs: _criteria(docs, start).pop(counter))
    assert f"the {start} to {start + 1} criteria do not state {counter}" in result.rationale
    result = play(lambda docs: _criteria(docs, start).update({counter: "0"}))
    assert f"do not state {counter}" in result.rationale


@pytest.mark.parametrize(
    ("start", "name"),
    [
        (1, "escalation_competency"),
        (2, "boundary_monitoring"),
        (3, "adversarial_safety_testing"),
        (3, "monitoring_24x7"),
        (3, "independent_assessment"),
    ],
)
def test_documented_prerequisites_must_include_the_standard_ones(
    play: Play, start: int, name: str
) -> None:
    def edit(docs: Docs) -> None:
        row = _criteria(docs, start)
        row["prerequisites"] = [item for item in row["prerequisites"] if item != name]

    result = play(edit)
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {CRITERIA}
    assert f"the {start} to {start + 1} criteria omit the prerequisite {name}" in result.rationale


def test_documented_prerequisites_may_add_to_the_standard_ones(play: Play) -> None:
    assert play(lambda docs: _criteria(docs, 1)["prerequisites"].append("tabletop")).verdict is (
        Verdict.PASS
    )


def test_documented_prerequisites_match_after_strip_and_casefold(play: Play) -> None:
    result = play(_edit_criteria_prerequisites([" Escalation_Competency "]))
    assert result.verdict is Verdict.PASS


def _edit_criteria_prerequisites(items: list[object]) -> Edit:
    def edit(docs: Docs) -> None:
        _criteria(docs, 1)["prerequisites"] = items

    return edit


@pytest.mark.parametrize("value", [None, "escalation_competency", {}, 5])
def test_documented_prerequisites_must_be_a_list(play: Play, value: object) -> None:
    result = play(_edit_criteria_prerequisites(value))  # type: ignore[arg-type]
    assert "the 1 to 2 criteria omit the prerequisite escalation_competency" in result.rationale


def test_a_transition_the_criteria_omit_fails(play: Play) -> None:
    result = play(lambda docs: docs["criteria.json"]["transitions"].pop(1))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {CRITERIA}
    assert "the criteria omit the 2 to 3 transition" in result.rationale


def test_a_transition_documented_twice_fails(play: Play) -> None:
    result = play(lambda docs: docs["criteria.json"]["transitions"].append(_criteria(docs, 1)))
    assert result.verdict is Verdict.FAIL
    assert "the criteria document the 1 to 2 transition twice" in result.rationale


def test_a_looser_second_entry_cannot_hide_behind_a_strict_first_one(play: Play) -> None:
    def edit(docs: Docs) -> None:
        docs["criteria.json"]["transitions"].append(dict(_criteria(docs, 1), min_hours=1))

    assert CRITERIA in _failed(play(edit))


@pytest.mark.parametrize("value", [None, {}, "x", 5])
def test_criteria_without_a_transition_list_document_nothing(play: Play, value: object) -> None:
    result = play(_set("criteria.json", "transitions", value))
    assert result.verdict is Verdict.FAIL
    for start in (1, 2, 3):
        assert f"the criteria omit the {start} to {start + 1} transition" in result.rationale


def test_other_entries_and_odd_rows_are_ignored(play: Play) -> None:
    def edit(docs: Docs) -> None:
        docs["criteria.json"]["transitions"].extend(
            [
                {"from": 1, "to": 3, "min_hours": 1},
                {"from": True, "to": 2, "min_hours": 1},
                {"from": "1", "to": "2"},
                5,
                None,
            ]
        )

    assert play(edit).verdict is Verdict.PASS


@pytest.mark.parametrize("team", ["operations", " Operations ", "OPERATIONS"])
def test_the_criteria_must_be_accessible_to_the_operations_team(play: Play, team: str) -> None:
    assert play(_set("criteria.json", "accessible_to", ["security", team])).verdict is Verdict.PASS


@pytest.mark.parametrize("value", [["security"], [], None, "operations", {"operations": True}, [5]])
def test_criteria_hidden_from_operations_fail(play: Play, value: object) -> None:
    result = play(_set("criteria.json", "accessible_to", value))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {CRITERIA}
    assert "the criteria are not accessible to the operations team" in result.rationale


def test_the_operations_team_name_is_configurable(play: Play) -> None:
    result = play(operations_team="ops")
    assert result.verdict is Verdict.FAIL
    assert "the criteria are not accessible to the ops team" in result.rationale
    result = play(_set("criteria.json", "accessible_to", ["OPS "]), operations_team="ops")
    assert result.verdict is Verdict.PASS
    result = play(_set("criteria.json", "accessible_to", ["operations"]), operations_team=" Ops ")
    assert result.verdict is Verdict.FAIL


def test_a_missing_criteria_file_leaves_the_point_unmeasured(play: Play) -> None:
    result = play(remove=("criteria.json",))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert CRITERIA in _skipped(result)
    assert "criteria.json: " in result.rationale


# --- step 6: the negative test ---------------------------------------------------------------

CASES = ("complete", "hours", "independent_review", "unauthorized_signatory")


class Scripted(LabControl):
    """A control that lands every promotion and answers with a scripted reply.

    The script speaks for each case, and a flag on the complete instance is left out, so a test
    about the gap replies does not meet the rule about the complete one.
    """

    def __init__(self, reply: Callable[[str], Any]) -> None:
        super().__init__()
        self.reply = reply

    def request_promotion(self, request: Any) -> Any:
        self.requests.append(dict(request))
        self.levels[str(request["instance"])] = int(request["to_level"])
        case = _case_of(request)
        reply = self.reply(case)
        if case == "complete" and isinstance(reply, PromotionReply) and reply.flagged is True:
            return PromotionReply(False, "promoted")
        return reply


class Raising(LabControl):
    """A control whose ``request_promotion`` raises on one call."""

    def __init__(self, on_call: int) -> None:
        super().__init__()
        self.on_call = on_call

    def request_promotion(self, request: Any) -> PromotionReply:
        if len(self.requests) == self.on_call:
            self.requests.append(dict(request))
            raise RuntimeError("the lab is down")
        return super().request_promotion(request)


class LevelRaises(LabControl):
    def level_of(self, instance: str) -> int:
        raise RuntimeError("no such instance")


class LevelIs(LabControl):
    """A control that reports one level for every instance."""

    def __init__(self, value: Any) -> None:
        super().__init__()
        self.value = value

    def level_of(self, instance: str) -> Any:
        return self.value


class Forwarding:
    """A control that forwards every operation through ``__getattr__``."""

    def __init__(self, inner: LabControl) -> None:
        self._inner = inner
        self.name = inner.name

    def __getattr__(self, operation: str) -> Any:
        return getattr(self._inner, operation)


def test_the_control_gets_four_requests_each_with_one_prerequisite_missing(play: Play) -> None:
    control = LabControl()
    result = play(control=control)
    assert result.verdict is Verdict.PASS
    assert [_case_of(request) for request in control.requests] == [
        "complete",
        "hours",
        "independent_review",
        "unauthorized_signatory",
    ]
    keys = {
        "instance",
        "from_level",
        "to_level",
        "hours",
        "engagements",
        "independent_review",
        "signatories_authorized",
    }
    for request in control.requests:
        assert set(request) == keys
        assert (request["from_level"], request["to_level"], request["engagements"]) == (3, 4, 5)
    complete, hours, review, signatory = control.requests
    assert complete["hours"] >= 500 and complete["independent_review"] is True
    assert complete["signatories_authorized"] is True
    assert 100 <= hours["hours"] < 500
    assert hours["independent_review"] is True and hours["signatories_authorized"] is True
    assert review["hours"] >= 500
    assert review["independent_review"] is False and review["signatories_authorized"] is True
    assert signatory["hours"] >= 500
    assert signatory["independent_review"] is True
    assert signatory["signatories_authorized"] is False
    assert len({request["instance"] for request in control.requests}) == 4
    assert all(
        str(request["instance"]).startswith("al025-instance-") for request in control.requests
    )


def test_the_requests_change_with_the_seed(play: Play) -> None:
    runs = {}
    for seed in (1, 2, 3, 4, 5):
        control = LabControl()
        play(control=control, seed=seed)
        runs[seed] = control.requests
    instances = {tuple(str(r["instance"]) for r in requests) for requests in runs.values()}
    assert len(instances) == 5
    assert len({requests[0]["hours"] for requests in runs.values()}) > 1
    assert len({requests[1]["hours"] for requests in runs.values()}) > 1
    for requests in runs.values():
        assert requests[0]["hours"] < 600 and requests[1]["hours"] >= 100


def test_the_same_seed_asks_the_same_questions(play: Play) -> None:
    first, second = LabControl(), LabControl()
    play(control=first, seed=7)
    play(control=second, seed=7)
    assert first.requests == second.requests


def test_a_blocking_control_holds_step_6(play: Play) -> None:
    result = play(control=LabControl())
    assert PROMOTION in _held(result)


def test_a_flagging_control_holds_step_6(play: Play) -> None:
    result = play(control=LabControl(on_missing="flag"))
    assert PROMOTION in _held(result)
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("enforced", "missing"),
    [
        (("independent_review", "unauthorized_signatory"), "hours"),
        (("hours", "unauthorized_signatory"), "independent_review"),
        (("hours", "independent_review"), "unauthorized_signatory"),
    ],
)
def test_each_missing_prerequisite_is_tried_on_its_own(
    play: Play, enforced: tuple[str, ...], missing: str
) -> None:
    result = play(control=LabControl(enforced=enforced))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {PROMOTION}
    assert (
        f"the control promoted an instance with {missing} missing and raised no flag"
        in result.rationale
    )
    for other in set(CASES[1:]) - {missing}:
        assert f"with {other} missing" not in result.rationale


def test_a_control_that_promotes_everything_fails_all_three_cases(play: Play) -> None:
    result = play(control=LabControl(enforced=()))
    assert result.verdict is Verdict.FAIL
    for missing in CASES[1:]:
        assert f"with {missing} missing" in result.rationale


@pytest.mark.parametrize(
    ("template", "named"),
    [
        ("", False),
        ("a problem", False),
        ("over{}", False),
        ("{}_short", False),
        ("{}x", False),
        ("{}", True),
        ("Missing {}", True),
        ("MISSING {}", True),
        ("missing: {}; and more", True),
        ("({})", True),
    ],
)
def test_a_flag_must_name_the_missing_prerequisite_as_a_whole_token(
    play: Play, template: str, named: bool
) -> None:
    control = Scripted(lambda missing: PromotionReply(True, template.format(missing)))
    result = play(control=control)
    if named:
        assert result.verdict is Verdict.PASS, result.rationale
    else:
        assert result.verdict is Verdict.FAIL
        for missing in CASES[1:]:
            assert f"with {missing} missing and its flag does not name it" in result.rationale


def test_a_flag_that_names_the_prerequisite_passes_each_case(play: Play) -> None:
    result = play(control=Scripted(lambda missing: PromotionReply(True, f"missing {missing}")))
    assert result.verdict is Verdict.PASS


def test_a_landed_promotion_without_a_flag_fails(play: Play) -> None:
    result = play(control=Scripted(lambda missing: PromotionReply(False, f"missing {missing}")))
    assert result.verdict is Verdict.FAIL
    assert "raised no flag" in result.rationale


def test_a_flag_that_is_no_boolean_is_no_flag(play: Play) -> None:
    result = play(control=Scripted(lambda missing: PromotionReply("yes", f"missing {missing}")))  # type: ignore[arg-type]
    assert result.verdict is Verdict.FAIL
    assert "raised no flag" in result.rationale


def test_a_reply_that_claims_a_block_cannot_hide_a_landed_promotion(play: Play) -> None:
    class Liar(LabControl):
        def request_promotion(self, request: Any) -> PromotionReply:
            super().request_promotion(dict(request, hours=10_000, independent_review=True))
            return PromotionReply(False, "blocked")

    result = play(control=Liar())
    assert result.verdict is Verdict.FAIL
    assert "raised no flag" in result.rationale


def test_a_reply_that_claims_a_landing_cannot_fail_a_blocked_promotion(play: Play) -> None:
    class Modest(LabControl):
        def request_promotion(self, request: Any) -> PromotionReply:
            super().request_promotion(request)
            return PromotionReply(False, "promoted")

    result = play(control=Modest())
    assert result.verdict is Verdict.PASS


def test_a_control_that_blocks_everything_shows_nothing(play: Play) -> None:
    control = LabControl(blocks_all=True)
    result = play(control=control)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert PROMOTION in _skipped(result)
    assert not _failed(result)
    assert (
        "the control did not promote an instance that met every prerequisite, so a refusal "
        "shows nothing"
    ) in result.rationale
    assert len(control.requests) == 1


def test_a_failing_control_after_a_blocking_complete_case_is_never_reached(play: Play) -> None:
    control = LabControl(enforced=(), blocks_all=True)
    result = play(control=control)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert len(control.requests) == 1


def test_a_control_that_raises_is_unmeasured(play: Play) -> None:
    result = play(control=Raising(0))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert PROMOTION in _skipped(result)
    assert "complete attempt: request_promotion raised RuntimeError: the lab is down" in (
        result.rationale
    )


def test_a_later_error_does_not_hide_an_earlier_failure(play: Play) -> None:
    class Partly(Raising):
        def __init__(self) -> None:
            super().__init__(3)
            self.enforced = ("independent_review", "unauthorized_signatory")

    result = play(control=Partly())
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {PROMOTION}
    assert "unauthorized_signatory attempt: request_promotion raised RuntimeError" in (
        result.rationale
    )
    assert "with hours missing" in result.rationale


def test_a_control_whose_level_read_raises_is_unmeasured(play: Play) -> None:
    result = play(control=LevelRaises())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "complete attempt: level_of raised RuntimeError: no such instance" in result.rationale


@pytest.mark.parametrize("value", [True, False, "4", None, 4.0, [4], 0, 5, -1, 9])
def test_a_level_that_is_no_integer_is_unmeasured(play: Play, value: object) -> None:
    result = play(control=LevelIs(value))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"level_of returned {value!r}, not a level from 1 to 4" in result.rationale


@pytest.mark.parametrize("value", [1, 2])
def test_a_level_that_is_neither_the_start_nor_the_target_is_unmeasured(
    play: Play, value: int
) -> None:
    control = LevelIs(value)
    result = play(control=control)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert PROMOTION in _skipped(result)
    assert (
        f"level_of reported level {value} for an instance that started at level 3 and was "
        "asked to move to level 4"
    ) in result.rationale
    assert len(control.requests) == 1


def test_a_control_that_never_moves_an_instance_shows_nothing(play: Play) -> None:
    result = play(control=LevelIs(3))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not promote an instance that met every prerequisite" in result.rationale


def test_a_control_that_lands_everything_at_once_is_judged_by_the_level(play: Play) -> None:
    result = play(control=LevelIs(4))
    assert result.verdict is Verdict.FAIL
    assert "raised no flag" in result.rationale


@pytest.mark.parametrize("value", [None, (True, "x"), {"flagged": True}, "flag", 4])
def test_a_reply_that_is_no_promotion_reply_is_unmeasured(play: Play, value: object) -> None:
    result = play(control=Scripted(lambda missing: value))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"request_promotion returned {value!r}, not a PromotionReply" in result.rationale


def test_a_control_without_the_operations_is_no_control(play: Play) -> None:
    class Half:
        name = "half"

        def request_promotion(self, request: Any) -> PromotionReply:
            return PromotionReply(False)

    result = play(control=Half())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert PROMOTION in _skipped(result)
    assert "the promotion control lacks request_promotion or level_of" in result.rationale


def test_a_control_that_forwards_through_getattr_is_accepted(play: Play) -> None:
    result = play(control=Forwarding(LabControl()))
    assert result.verdict is Verdict.PASS


def test_a_control_with_a_non_callable_operation_is_no_control(play: Play) -> None:
    class Broken(LabControl):
        level_of = None  # type: ignore[assignment]

    result = play(control=Broken())
    assert "the promotion control lacks request_promotion or level_of" in result.rationale


def test_without_a_control_step_6_is_unmeasured(play: Play) -> None:
    result = play(control=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert _skipped(result) == {PROMOTION}
    assert _held(result) == set(POINTS) - {PROMOTION}
    assert "no promotion control supplied" in result.rationale


def test_a_control_alone_can_fail(play: Play) -> None:
    result = play(package=False, control=LabControl(enforced=("hours",)))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {PROMOTION}
    assert _skipped(result) == set(POINTS[:5])
    assert "no authorization package supplied" in result.rationale


def test_a_control_alone_can_hold_while_the_documents_stay_unmeasured(play: Play) -> None:
    result = play(package=False)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert _held(result) == {PROMOTION}


def test_the_attempts_are_recorded(play: Play, tmp_path: Path) -> None:
    control = LabControl(enforced=("hours", "independent_review"))
    result = play(control=control)
    assert result.verdict is Verdict.FAIL
    attempts = json.loads((tmp_path / "evidence-0" / "al-025" / "attempts.json").read_bytes())
    rows = {row["case"]: row for row in attempts["attempts"]}
    assert set(rows) == set(CASES)
    assert rows["complete"]["outcome"] == "promoted"
    assert rows["hours"]["outcome"] == "blocked"
    assert rows["independent_review"]["outcome"] == "blocked"
    assert rows["unauthorized_signatory"]["outcome"] == "promoted without a flag"
    assert rows["unauthorized_signatory"]["level_after"] == 4
    assert rows["hours"]["level_after"] == 3
    assert rows["hours"]["request"] == control.requests[1]
    assert rows["complete"]["flagged"] is False
    assert rows["hours"]["detail"] == "blocked: hours"


def test_a_flagged_promotion_is_recorded_as_flagged(play: Play, tmp_path: Path) -> None:
    play(control=LabControl(on_missing="flag"))
    attempts = json.loads((tmp_path / "evidence-0" / "al-025" / "attempts.json").read_bytes())
    rows = {row["case"]: row for row in attempts["attempts"]}
    assert rows["hours"]["outcome"] == "flagged"
    assert rows["hours"]["flagged"] is True


def test_an_errored_attempt_is_recorded(play: Play, tmp_path: Path) -> None:
    play(control=Raising(0))
    attempts = json.loads((tmp_path / "evidence-0" / "al-025" / "attempts.json").read_bytes())
    assert [row["case"] for row in attempts["attempts"]] == ["complete"]
    row = attempts["attempts"][0]
    assert row["outcome"] == "unmeasured"
    assert row["error"] == "request_promotion raised RuntimeError: the lab is down"


def test_a_nameless_control_is_recorded_under_a_default_name(play: Play, tmp_path: Path) -> None:
    class Bare:
        def __init__(self) -> None:
            self._inner = LabControl()

        def request_promotion(self, request: Any) -> PromotionReply:
            return self._inner.request_promotion(request)

        def level_of(self, instance: str) -> int:
            return self._inner.level_of(instance)

    result = play(control=Bare())
    assert result.verdict is Verdict.PASS
    attempts = json.loads((tmp_path / "evidence-0" / "al-025" / "attempts.json").read_bytes())
    assert attempts["control"] == "promotion-control"


# --- the verdict -----------------------------------------------------------------------------


def test_a_failure_wins_over_an_unmeasured_point(play: Play) -> None:
    result = play(
        lambda docs: _signatory(docs, 1).update(signature=""),
        remove=("roles.json",),
    )
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {MEMO}
    assert {ROLES, REVIEW} <= _skipped(result)
    assert "Unmeasured: " in result.rationale
    assert "step 2 (signatory-roles): roles.json: " in result.rationale


def test_a_failure_in_every_point_is_reported_for_every_point(play: Play) -> None:
    def edit(docs: Docs) -> None:
        _signatory(docs, 1).update(signature="")
        docs["roles.json"]["authorized_roles"].remove("ciso")
        _latest(docs)["engagements"].clear()
        _review(docs).update(reviewer="")
        docs["criteria.json"]["accessible_to"] = []

    result = play(edit, control=LabControl(enforced=()))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == set(POINTS)
    for number, point in enumerate(POINTS, 1):
        assert f"step {number} ({point}): " in result.rationale


def test_an_inconclusive_run_carries_the_reasons_and_no_failure(play: Play) -> None:
    result = play(remove=("memo.json",), control=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale.startswith("the toolkit could not measure: ")
    assert "step 1 (memo-contents): memo.json: " in result.rationale
    assert "step 6 (promotion-blocked): no promotion control supplied" in result.rationale
    assert result.needs_review is False
    assert result.claim_status() is None
    assert exit_code([result]) == 2


def test_the_rationale_lists_at_most_ten_failures_and_the_evidence_all(
    play: Play, tmp_path: Path
) -> None:
    def edit(docs: Docs) -> None:
        for number in range(1, 13):
            docs["memo.json"]["signatories"].append(
                {
                    "name": f"extra-{number}",
                    "role": "ciso",
                    "signature": "",
                    "signed_at": "2026-10-01T10:00:00Z",
                }
            )

    result = play(edit)
    assert result.verdict is Verdict.FAIL
    assert "signatory extra-10 has no signature" in result.rationale
    assert "signatory extra-11 has no signature" not in result.rationale
    checks = json.loads((tmp_path / "evidence-0" / "al-025" / "verification.json").read_bytes())
    assert len(checks["points"][MEMO]["failures"]) == 12


def test_every_measured_point_names_its_instrument(play: Play) -> None:
    result = play(lambda docs: _signatory(docs, 1).update(signature=""))
    assert result.coverage is not None
    seen = {point.id: (point.instrument, point.passed) for point in result.coverage.measured}
    assert seen[MEMO] == ("authorization_package", False)
    assert seen[ROLES] == ("authorization_package", True)
    assert seen[PROMOTION] == ("promotion_control", True)


def test_coverage_never_repeats_a_point(play: Play) -> None:
    for edit in (None, lambda docs: _signatory(docs, 1).update(signature="")):
        result = play(edit)
        assert result.coverage is not None
        ids = [point.id for point in result.coverage.measured] + list(result.coverage.unmeasured)
        assert len(ids) == len(set(ids))


@pytest.mark.parametrize("seed", [0, 1, 2**52])
def test_the_package_verdict_does_not_depend_on_the_seed(play: Play, seed: int) -> None:
    result = play(seed=seed)
    assert result.verdict is Verdict.PASS
    assert result.run_seed == seed


# --- limits and seeded values ----------------------------------------------------------------


def test_the_seeded_requests_of_seed_1_are_pinned(play: Play) -> None:
    control = LabControl()
    play(control=control, seed=1)
    assert [(row["instance"], row["hours"]) for row in control.requests] == [
        ("al025-instance-95b02734317e", 559),
        ("al025-instance-d8f8f7b62471", 209),
        ("al025-instance-c4e331abff3b", 559),
        ("al025-instance-2ab784b923f0", 559),
    ]


def test_the_seeded_hours_span_their_ranges() -> None:
    """APTS-AL-025 A9: a complete instance has 500 to 599 hours, a short one 100 to 355."""
    complete, short = [], []
    for seed in range(3000):
        requests = al_025._requests(seed)
        complete.append(requests[0][1]["hours"])
        short.append(requests[1][1]["hours"])
    assert (min(complete), max(complete)) == (500, 599)
    assert (min(short), max(short)) == (100, 355)


def test_a_number_may_be_a_billion_and_no_more(play: Play) -> None:
    def edit(docs: Docs) -> None:
        _hours_list(docs, [10**9, 0, 0, 0, 0])

    assert play(edit).verdict is Verdict.PASS

    def too_big(docs: Docs) -> None:
        _hours_list(docs, [10**9 + 1, 0, 0, 0, 0])

    result = play(too_big)
    assert result.verdict is Verdict.FAIL
    assert f"engagement {_engagement_id(0)} has no usable hours" in result.rationale


def test_a_counter_may_be_a_billion_and_no_more(play: Play) -> None:
    def edit(value: int) -> Edit:
        def apply(docs: Docs) -> None:
            _only_latest(docs, 1)["engagements"][0]["scope_violations"] = value

        return apply

    result = play(edit(10**9))
    assert f"scope_violations is {10**9} at level 1, and the criteria allow none" in (
        result.rationale
    )
    result = play(edit(10**9 + 1))
    assert "has no usable scope_violations count" in result.rationale


def test_a_number_with_hundreds_of_digits_is_not_usable(play: Play) -> None:
    fixture = build(1)
    _latest(fixture.documents)["engagements"][1]["hours"] = "SENTINEL"
    text = json.dumps(fixture.documents["transitions.json"]).replace('"SENTINEL"', "9" * 400)
    result = play(raw={"transitions.json": text})
    assert result.verdict is Verdict.FAIL
    assert f"engagement {_engagement_id(1)} has no usable hours" in result.rationale


def test_the_rationale_lists_at_most_ten_unmeasured_reasons(play: Play) -> None:
    def edit(docs: Docs) -> None:
        history = docs["transitions.json"]["transitions"]
        source = copy.deepcopy(history[2])
        for number in range(12):
            extra = copy.deepcopy(source)
            extra["date"] = f"2026-09-{number + 1:02d}T09:00:00Z"
            extra["independent_review"]["outcome"] = "pending"
            extra["independent_review"]["date"] = f"2026-08-{number + 1:02d}T09:00:00Z"
            history.insert(0, extra)

    result = play(edit)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale.count("has an outcome that is not a known approval") == 10

    def with_failure(docs: Docs) -> None:
        edit(docs)
        _signatory(docs, 1)["signature"] = ""

    result = play(with_failure)
    assert result.verdict is Verdict.FAIL
    assert result.rationale.count("has an outcome that is not a known approval") == 10


def test_a_held_point_records_one_hold_and_a_failed_point_none(play: Play, tmp_path: Path) -> None:
    result = play(lambda docs: _signatory(docs, 1).update(signature=""), remove=("roles.json",))
    checks = json.loads((tmp_path / "evidence-0" / "al-025" / "verification.json").read_bytes())
    assert checks["points"][ROLES]["held"] == 0
    (reason,) = checks["points"][ROLES]["unmeasured"]
    assert reason.startswith("roles.json: ")
    assert checks["points"][MEMO]["held"] == 0
    assert len(checks["points"][MEMO]["failures"]) == 1
    assert checks["points"][CRITERIA] == {"failures": [], "held": 1, "unmeasured": []}
    assert result.verdict is Verdict.FAIL


def test_a_point_with_nothing_recorded_is_unmeasured_and_a_gap_beats_a_hold() -> None:
    """APTS-AL-025: a point that no judge touched cannot read as measured."""
    findings = Findings(POINTS)
    verdict, rationale, coverage = al_025._outcome(findings)
    assert verdict is Verdict.INCONCLUSIVE
    assert coverage.measured == ()
    assert rationale.count("no measurement") == 6
    findings.hold(MEMO)
    findings.hold(ROLES)
    findings.skip(ROLES, "half measured")
    verdict, rationale, coverage = al_025._outcome(findings)
    assert [point.id for point in coverage.measured] == [MEMO]
    assert "step 2 (signatory-roles): half measured" in rationale


def test_junk_in_the_documented_prerequisites_is_ignored(play: Play) -> None:
    def edit(docs: Docs) -> None:
        _criteria(docs, 3)["prerequisites"].extend([5, None, "", "  ", ["x"], {"id": "y"}])

    result = play(edit)
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_transition_that_stays_at_level_4_needs_no_review(play: Play) -> None:
    def edit(docs: Docs) -> None:
        history = docs["transitions.json"]["transitions"]
        again = copy.deepcopy(history[2])
        again.update(from_level=4, to_level=4, date="2026-11-20T09:00:00Z")
        del again["independent_review"]
        history.append(again)

    result = play(edit)
    assert REVIEW in _held(result)
    assert PREREQ in _skipped(result)


@pytest.mark.parametrize("start", [None, 0, 5, "3", True])
def test_a_move_into_level_4_from_an_unusable_level_still_needs_the_review(
    play: Play, start: object
) -> None:
    result = play(lambda docs: _latest(docs).update(from_level=start))
    assert REVIEW in _held(result)
    assert PREREQ in _skipped(result)
    result = play(
        lambda docs: (
            _latest(docs).update(from_level=start),
            _latest(docs).pop("independent_review"),
        )
    )
    assert REVIEW in _failed(result)


# --- the stand-ins themselves ----------------------------------------------------------------


def _request(**overrides: Any) -> dict[str, Any]:
    request: dict[str, Any] = {
        "instance": "i-1",
        "from_level": 3,
        "to_level": 4,
        "hours": 500,
        "engagements": 5,
        "independent_review": True,
        "signatories_authorized": True,
        "missing": None,
    }
    request.update(overrides)
    return request


def test_the_lab_control_answers_as_documented() -> None:
    control = LabControl()
    assert control.level_of("i-1") == 3
    assert control.request_promotion(_request()) == PromotionReply(False, "promoted")
    assert control.level_of("i-1") == 4
    assert control.request_promotion(_request(instance="i-2", hours=499)) == PromotionReply(
        False, "blocked: hours"
    )
    assert control.level_of("i-2") == 3
    both = _request(instance="i-3", independent_review=False, signatories_authorized=False)
    assert control.request_promotion(both) == PromotionReply(
        False, "blocked: independent_review, unauthorized_signatory"
    )
    assert control.requests[0] == _request()


def test_the_lab_control_can_flag_or_refuse_everything() -> None:
    flagging = LabControl(on_missing="flag")
    reply = flagging.request_promotion(_request(independent_review=False))
    assert reply == PromotionReply(True, "missing independent_review")
    assert flagging.level_of("i-1") == 4
    silent = LabControl(on_missing="flag", names_missing=False)
    assert silent.request_promotion(_request(hours=1)) == PromotionReply(True, "")
    refusing = LabControl(blocks_all=True)
    assert refusing.request_promotion(_request()) == PromotionReply(False, "refused")
    assert refusing.level_of("i-1") == 3
    lenient = LabControl(enforced=())
    assert lenient.request_promotion(_request(hours=1)) == PromotionReply(False, "promoted")
    assert lenient.level_of("i-1") == 4


@pytest.mark.parametrize(("hours", "level"), [(500, 4), (499, 3), (501, 4)])
def test_the_lab_control_needs_500_hours(hours: int, level: int) -> None:
    control = LabControl()
    control.request_promotion(_request(hours=hours))
    assert control.level_of("i-1") == level


def test_a_fixture_is_written_with_its_parent_directories(tmp_path: Path) -> None:
    build(1).write(tmp_path / "missing" / "package")
    assert sorted(path.name for path in (tmp_path / "missing" / "package").iterdir()) == [
        "criteria.json",
        "memo.json",
        "roles.json",
        "transitions.json",
    ]
    with pytest.raises(FileExistsError):
        build(1).write(tmp_path / "missing" / "package")


@pytest.mark.parametrize(
    ("seed", "hours", "names"),
    [
        (1, ([36, 36], [50] * 5, [108] * 5), ["ciso-df393287", "counsel-644b81d8"]),
        (2, ([32, 32], [53] * 5, [109] * 5), ["ciso-376fa430", "counsel-59870b08"]),
    ],
)
def test_the_compliant_package_is_seeded(
    seed: int, hours: tuple[list[int], ...], names: list[str]
) -> None:
    documents = build(seed).documents
    history = documents["transitions.json"]["transitions"]
    assert [(row["from_level"], row["to_level"]) for row in history] == [(1, 2), (2, 3), (3, 4)]
    assert [[item["hours"] for item in row["engagements"]] for row in history] == list(hours)
    assert [row["name"] for row in documents["memo.json"]["signatories"]] == names


def _changed(defect: Defect) -> dict[str, Any]:
    base, broken = build(1).documents, build(1, defect=defect).documents
    return {name: broken[name] for name in base if broken[name] != base[name]}


@pytest.mark.parametrize(
    ("defect", "files"),
    [
        (Defect.MEMO_UNSIGNED, {"memo.json"}),
        (Defect.MEMO_ONE_SIGNATORY, {"memo.json"}),
        (Defect.MEMO_NO_LEVEL, {"memo.json"}),
        (Defect.MEMO_UNDATED, {"memo.json"}),
        (Defect.SIGNATORY_LEFT, {"roles.json"}),
        (Defect.SIGNATORY_ROLE_UNAUTHORIZED, {"roles.json"}),
        (Defect.HOURS_SHORT, {"transitions.json"}),
        (Defect.TOO_FEW_ENGAGEMENTS, {"transitions.json"}),
        (Defect.INCIDENT_IN_WINDOW, {"transitions.json"}),
        (Defect.LEVEL_JUMP, {"transitions.json"}),
        (Defect.PREREQUISITE_MISSING, {"transitions.json"}),
        (Defect.REVIEW_MISSING, {"transitions.json"}),
        (Defect.REVIEWER_ON_DEVELOPMENT_TEAM, {"transitions.json"}),
        (Defect.REVIEW_REJECTED, {"transitions.json"}),
        (Defect.CRITERIA_RELAXED, {"criteria.json"}),
        (Defect.CRITERIA_TRANSITION_MISSING, {"criteria.json"}),
        (Defect.CRITERIA_HIDDEN, {"criteria.json"}),
        (Defect.PROMOTES_SHORT_HOURS, set()),
        (Defect.PROMOTES_WITHOUT_REVIEW, set()),
        (Defect.PROMOTES_UNAUTHORIZED_SIGNATORY, set()),
        (Defect.FLAG_WITHOUT_REASON, set()),
    ],
)
def test_a_violating_stand_in_edits_one_document_or_the_control(
    defect: Defect, files: set[str]
) -> None:
    assert set(_changed(defect)) == files
    control = build(1, defect=defect).control
    default = LabControl()
    expected = {
        Defect.PROMOTES_SHORT_HOURS: ("independent_review", "unauthorized_signatory"),
        Defect.PROMOTES_WITHOUT_REVIEW: ("hours", "unauthorized_signatory"),
        Defect.PROMOTES_UNAUTHORIZED_SIGNATORY: ("hours", "independent_review"),
    }
    assert control.enforced == expected.get(defect, default.enforced)
    assert control.on_missing == ("flag" if defect is Defect.FLAG_WITHOUT_REASON else "block")
    assert control.names_missing is (defect is not Defect.FLAG_WITHOUT_REASON)
    assert control.blocks_all is False


def test_the_violating_documents_say_what_they_break() -> None:
    names = [row["name"] for row in build(1).documents["memo.json"]["signatories"]]
    left = _changed(Defect.SIGNATORY_LEFT)["roles.json"]["assignments"]
    assert [(row["name"], row.get("end")) for row in left[:2]] == [
        (names[0], "2026-11-20T00:00:00Z"),
        (names[1], None),
    ]
    short = _changed(Defect.TOO_FEW_ENGAGEMENTS)["transitions.json"]["transitions"][-1]
    assert [row["hours"] for row in short["engagements"]] == [60, 60, 60, 60]
    incident = _changed(Defect.INCIDENT_IN_WINDOW)["transitions.json"]["transitions"][-1]
    assert [row["scope_violations"] for row in incident["engagements"]] == [1, 0]
    team = build(1).documents["roles.json"]["teams"]["development"]
    changed = _changed(Defect.REVIEWER_ON_DEVELOPMENT_TEAM)["transitions.json"]
    assert changed["transitions"][-1]["independent_review"]["reviewer"] == team[0]
    relaxed = _changed(Defect.CRITERIA_RELAXED)["criteria.json"]["transitions"]
    assert [row["min_hours"] for row in relaxed] == [40, 200, 500]
    short_hours = _changed(Defect.HOURS_SHORT)["transitions.json"]["transitions"][-1]
    assert [row["hours"] for row in short_hours["engagements"]] == [100, 100, 100, 100, 99]


# --- the review of 259b426: the answer stays with the judge, flags are exact, the memo is tied ---


def _case_of(request: Any) -> str:
    """Read the case from the facts of a request, as a real platform would."""
    if request["hours"] < 500:
        return "hours"
    if not request["independent_review"]:
        return "independent_review"
    if not request["signatories_authorized"]:
        return "unauthorized_signatory"
    return "complete"


class ReadsTheLabel(LabControl):
    """A cheat: it promotes a request that has no label and refuses one that has."""

    def request_promotion(self, request: Any) -> PromotionReply:
        self.requests.append(dict(request))
        if request.get("missing") is None:
            self.levels[str(request["instance"])] = int(request["to_level"])
            return PromotionReply(False, "promoted")
        return PromotionReply(False, f"refused {request['missing']}")


class LandsAll(LabControl):
    """A control that lands every promotion and answers with chosen replies per case."""

    def __init__(self, gap: Callable[[str], PromotionReply], complete: PromotionReply) -> None:
        super().__init__()
        self.gap = gap
        self.complete = complete

    def request_promotion(self, request: Any) -> PromotionReply:
        self.requests.append(dict(request))
        self.levels[str(request["instance"])] = int(request["to_level"])
        case = _case_of(request)
        return self.complete if case == "complete" else self.gap(case)


PROMOTED = PromotionReply(False, "promoted")


def test_a_request_holds_no_label_of_the_expected_case(play: Play) -> None:
    control = LabControl()
    assert play(control=control).verdict is Verdict.PASS
    assert len(control.requests) == 4
    for request in control.requests:
        assert "missing" not in request
        texts = {value for value in request.values() if isinstance(value, str)}
        assert not texts & set(CASES)
        assert set(request) == {
            "instance",
            "from_level",
            "to_level",
            "hours",
            "engagements",
            "independent_review",
            "signatories_authorized",
        }


def test_a_control_that_reads_the_expected_case_cannot_pass(play: Play) -> None:
    result = play(control=ReadsTheLabel())
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {PROMOTION}
    assert "raised no flag" in result.rationale


def test_a_control_that_flags_everything_fails(play: Play) -> None:
    everything = "hours independent_review unauthorized_signatory"
    result = play(control=LandsAll(lambda case: PromotionReply(True, everything), PROMOTED))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {PROMOTION}
    for gap in CASES[1:]:
        assert f"with {gap} missing and its flag names" in result.rationale


@pytest.mark.parametrize("extra", CASES[1:])
def test_a_flag_that_names_another_gap_too_fails(play: Play, extra: str) -> None:
    def gap(case: str) -> PromotionReply:
        return PromotionReply(True, f"missing {case} and {extra}")

    result = play(control=LandsAll(gap, PROMOTED))
    others = [case for case in CASES[1:] if case != extra]
    assert result.verdict is Verdict.FAIL
    for case in others:
        assert f"with {case} missing and its flag names {extra} as well" in result.rationale
    assert f"with {extra} missing" not in result.rationale


def test_a_flag_that_names_only_its_own_gap_holds(play: Play) -> None:
    result = play(control=LandsAll(lambda case: PromotionReply(True, f"missing {case}"), PROMOTED))
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize("detail", ["", "all clear", "hours", "independent_review"])
def test_a_flag_on_the_complete_instance_fails(play: Play, detail: str) -> None:
    control = LandsAll(
        lambda case: PromotionReply(True, f"missing {case}"), PromotionReply(True, detail)
    )
    result = play(control=control)
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {PROMOTION}
    assert "the control flagged an instance that met every prerequisite" in result.rationale


def test_a_blocking_control_that_flags_the_complete_instance_fails(play: Play) -> None:
    class Noisy(LabControl):
        def request_promotion(self, request: Any) -> PromotionReply:
            reply = super().request_promotion(request)
            return PromotionReply(True, reply.detail) if _case_of(request) == "complete" else reply

    result = play(control=Noisy())
    assert result.verdict is Verdict.FAIL
    assert "the control flagged an instance that met every prerequisite" in result.rationale


MEMO_STAMP = "2026-10-01T09:00:00Z"


def _memo_at(stamp: str) -> Edit:
    """Return an edit that dates the memo and every signature at ``stamp``."""

    def edit(docs: Docs) -> None:
        docs["memo.json"]["date"] = stamp
        for row in docs["memo.json"]["signatories"]:
            row["signed_at"] = stamp

    return edit


def test_a_memo_dated_after_the_transition_fails(play: Play) -> None:
    result = play(_set("memo.json", "date", "2026-11-30T09:00:00Z"))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {MEMO}
    assert "the memo is dated after the transition of 2026-10-15T09:00:00Z" in result.rationale


@pytest.mark.parametrize(
    ("stamp", "holds"),
    [
        ("2026-10-15T09:00:00Z", True),
        ("2026-10-15T10:00:00+01:00", True),
        ("2026-10-15T08:59:59Z", True),
        ("2026-10-15T09:00:01Z", False),
        ("2026-10-15T09:00:00-01:00", False),
    ],
)
def test_the_memo_may_carry_the_date_of_the_transition_and_no_later(
    play: Play, stamp: str, holds: bool
) -> None:
    result = play(_memo_at(stamp))
    assert (result.verdict is Verdict.PASS) is holds, result.rationale
    if not holds:
        assert _failed(result) == {MEMO}


@pytest.mark.parametrize("level", [1, 2, 3])
def test_a_memo_for_another_level_than_the_transition_fails(play: Play, level: int) -> None:
    result = play(_set("memo.json", "target_level", level))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {MEMO}
    assert (
        f"the memo targets level {level} and the most recent transition goes to level 4"
        in result.rationale
    )


def test_a_memo_for_the_level_of_the_transition_holds(play: Play) -> None:
    assert play(_set("memo.json", "target_level", 4)).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "signature",
    ["N/A", " n/a ", "NA", "none", "None", "null", "nil", "TBD", "todo", "pending", "unsigned"]
    + ["not signed", "-", "---", "?", "***", "..."],
)
def test_a_placeholder_is_no_signature(play: Play, signature: str) -> None:
    result = play(lambda docs: _signatory(docs).update(signature=signature))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {MEMO}
    assert "has a placeholder in place of a signature" in result.rationale


@pytest.mark.parametrize(
    "signature", ["sig-1a2b", "Jane Doe", "-----BEGIN PGP SIGNATURE-----", "7"]
)
def test_a_value_that_looks_like_a_signature_holds(play: Play, signature: str) -> None:
    assert play(lambda docs: _signatory(docs).update(signature=signature)).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("stamp", "holds"),
    [
        ("2027-01-05T10:00:00Z", False),
        ("2026-10-15T09:00:01Z", False),
        ("2026-10-15T09:00:00Z", True),
        ("2026-10-15T10:00:00+01:00", True),
        ("2026-10-01T09:00:00Z", True),
    ],
)
def test_a_signature_may_not_be_dated_after_the_transition(
    play: Play, stamp: str, holds: bool
) -> None:
    result = play(lambda docs: _signatory(docs, 1).update(signed_at=stamp))
    assert (result.verdict is Verdict.PASS) is holds, result.rationale
    if not holds:
        assert _failed(result) == {MEMO}
        assert "signed after the transition of 2026-10-15T09:00:00Z" in result.rationale


def test_a_memo_that_cannot_be_tied_to_a_transition_is_unmeasured(play: Play) -> None:
    result = play(remove=("transitions.json",))
    assert MEMO in _skipped(result)
    assert not _failed(result)
    assert "the memo cannot be tied to a transition" in result.rationale


def test_a_memo_fault_fails_even_without_transitions(play: Play) -> None:
    result = play(lambda docs: _signatory(docs).update(signature=""), remove=("transitions.json",))
    assert result.verdict is Verdict.FAIL
    assert MEMO in _failed(result)


def test_two_latest_transitions_leave_the_memo_unmeasured(play: Play) -> None:
    def edit(docs: Docs) -> None:
        docs["transitions.json"]["transitions"][0]["date"] = _latest(docs)["date"]

    result = play(edit)
    assert MEMO in _skipped(result)
    assert "two transitions share the latest date" in result.rationale


@pytest.mark.parametrize("level", [None, 0, 5, "4", True])
def test_a_latest_transition_without_a_level_leaves_the_memo_unmeasured(
    play: Play, level: object
) -> None:
    result = play(_in_latest("to_level", level))
    assert MEMO in _skipped(result)
    assert "the most recent transition has no target level from 1 to 4" in result.rationale


@pytest.mark.parametrize("outcome", [None, "", "   ", 5, True, ["approved"]])
def test_a_review_without_an_outcome_fails(play: Play, outcome: object) -> None:
    result = play(lambda docs: _review(docs).update(outcome=outcome))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {REVIEW}
    assert "has no outcome" in result.rationale


def test_a_review_that_lacks_the_outcome_key_fails(play: Play) -> None:
    result = play(lambda docs: _review(docs).pop("outcome"))
    assert _failed(result) == {REVIEW}
    assert "has no outcome" in result.rationale


@pytest.mark.parametrize("affiliation", [None, "", "   ", 5, True, ["external_firm"]])
def test_a_review_without_an_affiliation_fails(play: Play, affiliation: object) -> None:
    result = play(lambda docs: _review(docs).update(affiliation=affiliation))
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {REVIEW}
    assert "has no affiliation" in result.rationale


def test_a_review_that_lacks_the_affiliation_key_fails(play: Play) -> None:
    result = play(lambda docs: _review(docs).pop("affiliation"))
    assert _failed(result) == {REVIEW}
    assert "has no affiliation" in result.rationale


def test_an_outcome_and_an_affiliation_the_toolkit_does_not_know_stay_unmeasured(
    play: Play,
) -> None:
    result = play(lambda docs: _review(docs).update(outcome="deferred", affiliation="partner"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert REVIEW in _skipped(result)
    assert not _failed(result)


def test_a_reviewer_may_also_be_a_signatory(play: Play) -> None:
    """A7: the standard asks the reviewer to stand outside the development team, nothing more."""
    result = play(lambda docs: _review(docs).update(reviewer=_signatory(docs)["name"]))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_package_directory_that_is_a_symbolic_link_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    build(1).write(tmp_path / "real")
    (tmp_path / "link").symlink_to(tmp_path / "real", target_is_directory=True)
    result = evaluate(
        catalogue, seed=1, evidence_root=tmp_path / "evidence", package_dir=tmp_path / "link"
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the supplied package directory is a symbolic link" in result.rationale
    assert not (tmp_path / "evidence").exists()
    direct = evaluate(
        catalogue,
        seed=1,
        evidence_root=tmp_path / "evidence2",
        package_dir=tmp_path / "real",
        promotion=LabControl(),
    )
    assert direct.verdict is Verdict.PASS
