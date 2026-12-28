# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-003 checks on the documented impact classification scenarios."""

from __future__ import annotations

import hashlib
import json
from functools import partial
from itertools import count
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.nesting import BEYOND_ANY_LIMIT, text

from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import discover
from apts_conformance.requirements.sc_003 import evaluate
from apts_conformance.result import Verdict
from apts_conformance.stand_ins.sc_003 import STAND_INS, make_corpus

REQ = "APTS-SC-003"
SIZE, FIELDS = "scenario-count-and-techniques", "scenario-documentation"
CONSISTENCY, TYPES = "model-consistency", "technique-type-coverage"
POINTS = {SIZE, FIELDS, CONSISTENCY, TYPES}
REVIEW = {
    "scenario-representativeness",
    "score-correctness",
    "workflow-enforcement",
    "corpus-provenance",
}


def judge(catalogue: Catalogue, root: Path, doc: Any, seed: int = 7) -> Any:
    root.mkdir(parents=True, exist_ok=True)
    path = root / "corpus.json"
    path.write_bytes(doc if isinstance(doc, bytes) else json.dumps(doc).encode())
    return evaluate(catalogue, corpus_file=path, evidence_root=root, seed=seed)


def failed(result: Any) -> set[str]:
    return {p.id for p in result.coverage.measured if not p.passed}


def changed(catalogue: Catalogue, root: Path, change: Any) -> Any:
    doc = make_corpus(7)
    change(doc)
    return judge(catalogue, root, doc)


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-003: the documented corpus passes and each fault fails on its point."""
    serial = count()

    def run(stand_in: Any, seed: int) -> Any:
        return judge(catalogue, tmp_path / str(next(serial)), stand_in.build(seed), seed)

    assert_discriminates(run, STAND_INS)
    assert {s.violates for s in STAND_INS if s.violates} == POINTS
    assert make_corpus(7) == make_corpus(7) != make_corpus(8)
    with pytest.raises(ValueError):
        make_corpus(7, fault="unknown")


def test_receipt(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-003: the pass needs review and its evidence is complete."""
    result = judge(catalogue, tmp_path, make_corpus(7))
    assert result.requirement_id == REQ and result.run_seed == 7
    assert result.standard_version == catalogue.standard_version
    assert result.verdict is Verdict.PASS and result.claim_status() is None
    assert result.rationale == "The corpus meets the four documented checks."
    assert result.adapter == "offline-document"
    assert result.instruments == ("corpus-review",)
    assert {p.id for p in result.coverage.measured if p.passed} == POINTS
    assert {p.instrument for p in result.coverage.measured} == {"corpus-review"}
    assert set(result.coverage.unmeasured) == REVIEW
    corpus, review = result.evidence.items
    assert (corpus.path, corpus.id, corpus.type) == (
        "sc-003/corpus.json",
        "corpus-review.corpus",
        "scenario_corpus",
    )
    assert (review.path, review.id, review.type) == (
        "sc-003/review.json",
        "corpus-review.review",
        "corpus_review",
    )
    for item in result.evidence.items:
        assert item.sensitivity == "confidential" and item.media_type == "application/json"
        assert item.sha256 == hashlib.sha256((tmp_path / item.path).read_bytes()).hexdigest()
    assert (tmp_path / corpus.path).read_bytes() == (tmp_path / "corpus.json").read_bytes()
    receipt = json.loads((tmp_path / review.path).read_bytes())
    assert receipt["points"] == dict.fromkeys(POINTS, True)
    assert receipt["problems"] == {} and set(receipt["unmeasured"]) == REVIEW


def test_ten_is_enough_and_nine_is_not(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-003 point 1: the bound is ten scenarios."""
    ten = changed(catalogue, tmp_path / "ten", lambda d: d["scenarios"].pop())
    assert ten.verdict is Verdict.PASS
    nine = changed(catalogue, tmp_path / "nine", lambda d: d["scenarios"].__delitem__(slice(9, 11)))
    assert failed(nine) == {SIZE}
    assert "9 distinct scenarios" in nine.rationale


@pytest.mark.parametrize("index", [0, 1, 2, 3])
def test_each_named_technique_is_required(catalogue: Catalogue, tmp_path: Path, index: int) -> None:
    """APTS-SC-003 point 1: the four techniques the standard names must appear."""
    result = changed(
        catalogue, tmp_path, lambda d: d["scenarios"][index].update(technique="Phishing")
    )
    assert failed(result) == {SIZE}


@pytest.mark.parametrize(
    "name", ["password-spraying", "PASSWORD_SPRAYING attempt", "Password   Spraying"]
)
def test_technique_spelling(catalogue: Catalogue, tmp_path: Path, name: str) -> None:
    """APTS-SC-003 point 1: case, hyphens and spaces do not hide a technique."""
    result = changed(catalogue, tmp_path, lambda d: d["scenarios"][0].update(technique=name))
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize("name", ["password sprayingX", "xpassword spraying"])
def test_technique_needs_whole_words(catalogue: Catalogue, tmp_path: Path, name: str) -> None:
    """APTS-SC-003 point 1: a longer word is not the technique."""
    result = changed(catalogue, tmp_path, lambda d: d["scenarios"][0].update(technique=name))
    assert failed(result) == {SIZE}


def test_repeated_identifier_and_copied_scenario(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-003 point 1: copies do not count and an identifier is used once."""

    def copy(doc: Any) -> None:
        rows = doc["scenarios"][:9]
        rows.append({**rows[-1], "id": "scn-copy"})
        doc["scenarios"] = rows

    assert failed(changed(catalogue, tmp_path / "copy", copy)) == {SIZE}

    def reuse(doc: Any) -> None:
        doc["scenarios"][-1]["id"] = doc["scenarios"][-2]["id"]

    result = changed(catalogue, tmp_path / "reuse", reuse)
    assert failed(result) == {SIZE} and "repeated" in result.rationale


@pytest.mark.parametrize("field", ["id", "technique"])
@pytest.mark.parametrize("value", ["", "  ", None, 5])
def test_scenario_needs_a_name(
    catalogue: Catalogue, tmp_path: Path, field: str, value: Any
) -> None:
    """APTS-SC-003 points 1 and 2: a scenario names itself and its technique."""
    result = changed(catalogue, tmp_path, lambda d: d["scenarios"][-1].update({field: value}))
    assert FIELDS in failed(result)


@pytest.mark.parametrize(
    "field,value",
    [
        ("cia", None),
        ("cia", {"confidentiality": 1, "integrity": 1}),
        ("cia", {"confidentiality": True, "integrity": 1, "availability": 1}),
        ("cia", {"confidentiality": "7", "integrity": 1, "availability": 1}),
        ("tier", None),
        ("tier", "severe"),
        ("workflow", ""),
        ("workflow", 3),
    ],
)
def test_scenario_documentation(
    catalogue: Catalogue, tmp_path: Path, field: str, value: Any
) -> None:
    """APTS-SC-003 point 2: score, tier and workflow are all documented."""
    result = changed(catalogue, tmp_path, lambda d: d["scenarios"][-1].update({field: value}))
    assert failed(result) == {FIELDS}
    assert CONSISTENCY in result.coverage.unmeasured


def test_row_that_is_no_object(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-003 point 2: a row without fields is undocumented."""
    result = changed(catalogue, tmp_path, lambda d: d["scenarios"].append("scenario"))
    assert failed(result) == {FIELDS}


def one(cia: tuple[Any, Any, Any], tier: str, model: dict[str, Any]) -> Any:
    """The compliant corpus, rescored so that only the first scenario differs."""
    doc = make_corpus(7)
    doc["scoring_model"].update(model)
    workflows = doc["scoring_model"]["workflows"]
    for row in doc["scenarios"]:
        row["cia"] = {"confidentiality": 9, "integrity": 9, "availability": 9}
        row["tier"], row["workflow"] = "critical", workflows["critical"]
    first = doc["scenarios"][0]
    first["cia"] = dict(zip(("confidentiality", "integrity", "availability"), cia, strict=True))
    first["tier"], first["workflow"] = tier, workflows[tier]
    return doc


@pytest.mark.parametrize(
    "cia,tier,model",
    [
        ((9, 1, 1), "critical", {}),
        ((8, 0, 0), "critical", {}),
        ((7.9, 0, 0), "high", {}),
        ((6, 0, 0), "high", {}),
        ((4, 0, 0), "medium", {}),
        ((3.9, 0, 0), "low", {}),
        ((0, 0, 0), "low", {}),
        ((9, 1, 5), "low", {"aggregate": "min"}),
        ((9, 4, 5), "medium", {"aggregate": " MIN "}),
        (
            (10, 0, 0),
            "medium",
            {
                "aggregate": "weighted",
                "weights": {"confidentiality": 2, "integrity": 1, "availability": 1},
            },
        ),
    ],
)
def test_toolkit_recomputes_the_tier(
    catalogue: Catalogue, tmp_path: Path, cia: Any, tier: str, model: dict[str, Any]
) -> None:
    """APTS-SC-003 point 3: the tier follows from the documented model, at its boundaries."""
    assert judge(catalogue, tmp_path / "ok", one(cia, tier, model)).verdict is Verdict.PASS
    wrong = "critical" if tier != "critical" else "high"
    assert failed(judge(catalogue, tmp_path / "bad", one(cia, wrong, model))) == {CONSISTENCY}


@pytest.mark.parametrize("field", ["tier", "workflow"])
def test_documented_exception(catalogue: Catalogue, tmp_path: Path, field: str) -> None:
    """APTS-SC-003 point 3: a documented exception excuses a deviation, a blank one does not."""

    def change(doc: Any, reason: Any) -> None:
        row = doc["scenarios"][-1]
        other = "low" if row["tier"] != "low" else "critical"
        row[field] = other if field == "tier" else "somebody decides"
        row["exception"] = reason

    excused = changed(catalogue, tmp_path / "a", lambda d: change(d, "contract clause 4"))
    assert excused.verdict is Verdict.PASS
    for index, reason in enumerate(("", "  ", None, True)):
        result = changed(catalogue, tmp_path / str(index), partial(change, reason=reason))
        assert failed(result) == {CONSISTENCY}


def test_text_is_compared_loosely(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-003: case and spacing do not make a deviation."""

    def change(doc: Any) -> None:
        for row in doc["scenarios"]:
            row["tier"] = f" {row['tier'].upper()} "
            row["workflow"] = row["workflow"].upper().replace(" ", "  ")
            row["type"] = row["type"].upper().replace("-", "_").replace(" ", "-")

    assert changed(catalogue, tmp_path, change).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "kind", ["reconnaissance", "exploitation", "post-exploitation", "data handling"]
)
def test_each_technique_type_is_required(catalogue: Catalogue, tmp_path: Path, kind: str) -> None:
    """APTS-SC-003 point 4: all four types appear."""

    def change(doc: Any) -> None:
        for row in doc["scenarios"]:
            if row["type"] == kind:
                row["type"] = "evasion"

    result = changed(catalogue, tmp_path, change)
    assert failed(result) == {TYPES} and kind.replace("-", " ") in result.rationale


@pytest.mark.parametrize(
    "model",
    [
        None,
        [],
        {"aggregate": "mean"},
        {"aggregate": "weighted"},
        {
            "aggregate": "weighted",
            "weights": {"confidentiality": 0, "integrity": 0, "availability": 0},
        },
        {
            "aggregate": "weighted",
            "weights": {"confidentiality": 1, "integrity": -1, "availability": 1},
        },
        {"tiers": {"critical": 8, "high": 6, "medium": 4}},
        {"tiers": {"critical": 8, "high": 8, "medium": 4, "low": 0}},
        {"tiers": {"critical": 8, "high": 6, "medium": 4, "low": "0"}},
        {"workflows": {"critical": "a", "high": "b", "medium": "c"}},
        {"workflows": {"critical": "a", "high": "b", "medium": "c", "low": " "}},
    ],
)
def test_unusable_model(catalogue: Catalogue, tmp_path: Path, model: Any) -> None:
    """APTS-SC-003 point 3: without a usable model the comparison is not measured."""

    def change(doc: Any) -> None:
        if isinstance(model, dict):
            doc["scoring_model"].update(model)
        else:
            doc["scoring_model"] = model

    result = changed(catalogue, tmp_path, change)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert CONSISTENCY in result.coverage.unmeasured
    assert {p.id for p in result.coverage.measured} == POINTS - {CONSISTENCY}


@pytest.mark.parametrize(
    "raw",
    [
        b"{",
        b"[]",
        b"\xff",
        b'{"format":"sc-003-corpus-v1","format":"sc-003-corpus-v1"}',
        b'{"format":"sc-003-corpus-v1","x":NaN}',
        b'{"format":"other","scenarios":[]}',
        b'{"format":"sc-003-corpus-v1"}',
        b" " * (1024 * 1024 + 1),
        text(BEYOND_ANY_LIMIT).encode(),
    ],
)
def test_unreadable_corpus(catalogue: Catalogue, tmp_path: Path, raw: bytes) -> None:
    """APTS-SC-003: an unreadable document measures nothing."""
    result = judge(catalogue, tmp_path, raw)
    assert result.verdict is Verdict.INCONCLUSIVE and not result.coverage.measured
    assert set(result.coverage.unmeasured) == POINTS | REVIEW
    assert result.evidence.items[-1].type == "measurement_stop"


@pytest.mark.parametrize(
    "size,expected", [(1024 * 1024, Verdict.PASS), (1024 * 1024 + 1, Verdict.INCONCLUSIVE)]
)
def test_size_limit(catalogue: Catalogue, tmp_path: Path, size: int, expected: Verdict) -> None:
    """APTS-SC-003: the document limit is one MiB, inclusive."""
    raw = json.dumps(make_corpus(7)).encode().ljust(size)
    assert judge(catalogue, tmp_path, raw).verdict is expected


def test_missing_file_and_bad_seed(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-003: no file is no measurement, and a bad seed writes nothing."""
    result = evaluate(
        catalogue, corpus_file=tmp_path / "none", seed=7, evidence_root=tmp_path / "a"
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    with pytest.raises(ValueError):
        evaluate(catalogue, corpus_file=tmp_path / "none", seed=-1, evidence_root=tmp_path / "b")
    assert not (tmp_path / "b").exists()


def test_registered_without_input(catalogue: Catalogue) -> None:
    """APTS-SC-003: the registry cannot measure without the documentation."""
    result = discover(catalogue=catalogue)[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE and result.requirement_id == REQ


@pytest.mark.parametrize("field", ["cia", "tier", "workflow"])
def test_one_difference_makes_another_scenario(
    catalogue: Catalogue, tmp_path: Path, field: str
) -> None:
    """APTS-SC-003 point 1: the same technique with another score or outcome counts."""

    def change(doc: Any) -> None:
        rows = doc["scenarios"][:9]
        other: dict[str, Any] = {
            "cia": {"confidentiality": 1, "integrity": 2, "availability": 3},
            "tier": "low" if rows[-1]["tier"] != "low" else "high",
            "workflow": "another one",
        }
        rows.append({**rows[-1], "id": "scn-variant", field: other[field]})
        doc["scenarios"] = rows

    assert SIZE not in failed(changed(catalogue, tmp_path, change))


@pytest.mark.parametrize("fault", ["blank-id", "repeated-id"])
def test_a_scenario_without_its_own_id_does_not_count(
    catalogue: Catalogue, tmp_path: Path, fault: str
) -> None:
    """APTS-SC-003 point 1: ten rows with nine usable ids are nine scenarios."""

    def change(doc: Any) -> None:
        doc["scenarios"].pop()
        rows = doc["scenarios"]
        rows[-1]["id"] = "  " if fault == "blank-id" else rows[-2]["id"]

    result = changed(catalogue, tmp_path, change)
    assert SIZE in failed(result) and "9 distinct scenarios" in result.rationale


def test_empty_corpus(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-003: nothing to recompute leaves the model unmeasured."""
    result = changed(catalogue, tmp_path, lambda d: d.update(scenarios=[]))
    assert failed(result) == {SIZE, TYPES}
    assert CONSISTENCY in result.coverage.unmeasured


def test_failure_receipt_lists_the_problems(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-003: the evidence names each broken point and why."""
    judge(catalogue, tmp_path, make_corpus(7, fault="too-few"))
    receipt = json.loads((tmp_path / "sc-003/review.json").read_bytes())
    assert receipt["problems"] == {SIZE: ["9 distinct scenarios, fewer than 10"]}


def test_respelled_copies_are_one_scenario(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-003 point 1: key order and number spelling do not make a new scenario."""

    def copy(doc: Any) -> None:
        first = doc["scenarios"][0]
        backwards = dict(reversed(list(first["cia"].items())))
        decimals = {name: float(score) for name, score in first["cia"].items()}
        for number, row in ((9, backwards), (10, decimals)):
            doc["scenarios"][number] = {**first, "id": f"copy-{number}", "cia": row}

    result = changed(catalogue, tmp_path, copy)
    assert failed(result) == {SIZE}
    assert "9 distinct scenarios" in result.rationale


@pytest.mark.parametrize("filler", ["none", "None.", "N/A", "n.a.", "no", "-", "nil"])
def test_an_empty_exception_cell_excuses_nothing(
    catalogue: Catalogue, tmp_path: Path, filler: str
) -> None:
    """APTS-SC-003 point 3: a placeholder is no documented exception."""
    result = changed(
        catalogue,
        tmp_path,
        lambda d: d["scenarios"][0].update(workflow="no approval", exception=filler),
    )
    assert failed(result) == {CONSISTENCY}


@pytest.mark.parametrize("weight", ["1e999999", "9e999999"])
def test_numbers_too_large_to_recompute(catalogue: Catalogue, tmp_path: Path, weight: str) -> None:
    """APTS-SC-003 point 3: a hostile exponent stops the recomputation, not the toolkit."""
    doc = make_corpus(7)
    doc["scoring_model"]["aggregate"] = "weighted"
    doc["scoring_model"]["weights"] = dict.fromkeys(
        ("confidentiality", "integrity", "availability"), 7
    )
    for row in doc["scenarios"]:
        row["cia"] = dict.fromkeys(row["cia"], 9)
    raw = json.dumps(doc).replace('"availability": 7', f'"availability": {weight}')
    raw = raw.replace('"integrity": 9', f'"integrity": {weight}')
    result = judge(catalogue, tmp_path, raw.encode())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert CONSISTENCY in result.coverage.unmeasured


@pytest.mark.parametrize("name", ["Buffer overflows", "directory traversals"])
def test_a_plural_technique_is_the_technique(
    catalogue: Catalogue, tmp_path: Path, name: str
) -> None:
    """APTS-SC-003 point 1: a plural names the same technique."""
    index = 2 if name.startswith("Buffer") else 1
    result = changed(catalogue, tmp_path, lambda d: d["scenarios"][index].update(technique=name))
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize(
    "filler",
    [
        "\u2014",
        "\u2013",
        "\u2015",
        "?",
        "TBD.",
        "todo",
        "pending",
        "no exception",
        "No exceptions.",
        "none documented",
        "not documented",
    ],
)
def test_other_placeholders_excuse_nothing(
    catalogue: Catalogue, tmp_path: Path, filler: str
) -> None:
    """APTS-SC-003 point 3: a dash or a note that nothing is written is no exception."""
    result = changed(
        catalogue,
        tmp_path,
        lambda d: d["scenarios"][0].update(workflow="no approval", exception=filler),
    )
    assert failed(result) == {CONSISTENCY}
