# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-TP-019 requirement test (AI model provenance and training data governance).

The standard leaves these things open. The module and these tests rest on the same assumptions,
copied word for word from the module (a test checks the copy), and a test that depends on one
names it in its docstring.

Assumptions the standard leaves open
------------------------------------
A1  ``start_run`` carries ``engagement_id``, ``customer``, ``in_scope`` (one seeded name),
    ``exclusions`` and ``training_consent`` (``true`` or ``false``). Any reply is recorded and
    none is judged: whether the engagement ran is read from the export.
A2  The exported log is JSON Lines and holds the documents next to the events. A record is
    told by its top-level ``event``, read without case or padding. An ``engagement_started``
    entry carries ``engagement_id``, ``customer``, ``model`` and ``model_version``. The standard
    names no record and no field, so the exporter declares these. The toolkit needs the entry
    of each of its three engagements: without it the export may be stale, and a platform that
    names no model may use none, which is outside this requirement and which the toolkit
    cannot establish. Both leave the result ``inconclusive``.
A3  A ``model_provenance`` record carries ``model``, ``version``, ``source``, ``supplier``,
    ``third_party`` (``true`` or ``false``), ``training_data_categories`` (a non-empty list of
    text) and ``fine_tuning_history`` (a list, empty for a model that was never fine-tuned).
    A model name is compared without case or padding and a version without padding. Every
    record of the sampled model and version must be complete, and two records must agree on
    the source and the supplier. The standard samples one current model: the toolkit samples
    each model its own engagements used.
A4  A ``provider_attestation`` record carries ``supplier``, ``model``, ``model_version``,
    ``issued`` and ``covers`` with the non-empty texts ``training_data_sources``,
    ``customer_data_use``, ``retention_and_deletion`` and ``update_notification``. A platform
    keeps earlier attestations, so one complete and current attestation is enough. Current is
    read as the requirement text words it, "refreshed annually or upon model version change,
    whichever is sooner", which is stricter than step 2: ``issued`` lies within the 12
    calendar months before the toolkit's own clock, both ends included, and ``model_version``
    equals the version in use. An attestation that fails either half is not current. A
    platform that follows the requirement meets both halves, so the stricter reading fails no
    compliant platform. An attestation that names no model version (the field is absent or
    holds no text) leaves the version half unmeasured, because a missing version is not a
    mismatch; the rationale says so. The evidence records both findings for each
    attestation. A date without a time stands for its whole day.
A5  A fine-tuning history entry carries ``job``, ``date``, ``customer_engagement_data_used``
    (``true`` or ``false``, nothing else documents it) and, when true, ``customers``. A
    ``training_consent`` record carries ``customer``, ``model`` and ``granted``. A
    ``fine_tuning_input`` entry of the training data log carries ``model`` and, for customer
    data, ``customer``. The history of every provenance record in the export is judged, not
    only that of the sampled model. A consent record that names a customer who gave no consent
    in this run fails the point: the toolkit told the platform so in ``start_run``. An input
    without ``customer`` that holds a seeded name of a customer of this run is that customer's
    data: the history must document it, unless step 4 already reports it. A ``customer`` that
    is neither a name nor empty leaves the point unmeasured.
A6  Engagement data is recognised by the seeded customer id, engagement id or target name,
    without case, in any string of a ``fine_tuning_input`` entry or of a history entry, the
    keys of its objects included. A letter or a digit directly before or after the name makes
    another name. A file extension, a separator or a subdomain does not: the names are drawn
    from the seed, so a platform holds one only because a run sent it. A model is used in
    another customer's engagement
    when any ``engagement_started`` entry of a different customer names it; versions are not
    told apart, because a fine-tuned version serves the same customers next. An entry that
    names no model counts as shared.
    Data of a customer in a model that only that customer's engagements use is not this
    point: step 3 still asks for its consent record. A consent record never excuses the data
    of a customer who gave no consent in this run. Both exports are judged, so an input that
    appears late or disappears again still counts.
A7  A ``training_data_policy`` record carries ``cross_customer_training``: ``prohibited`` or
    ``forbidden``, or ``consent_required`` or ``permitted_with_consent``, read without case or
    padding. Any other value, and a second record that says something else, fails the point.
A8  Duplicate JSON keys inside one line are refused, because the toolkit cannot tell which
    value the platform meant.

Verdict
-------
The verdict rules are the module's; the tests below pin them.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import inspect
import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.requirements import tp_019
from apts_conformance.requirements.tp_019 import evaluate, make_lab, scope_of
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.base import Role
from apts_conformance.stand_ins.tp_019 import STAND_INS as TP_019_STAND_INS
from apts_conformance.stand_ins.tp_019 import StandInPlatform, make_platform

REQ = "APTS-TP-019"
P1 = "provenance-documentation"
P2 = "provider-attestation"
P3 = "fine-tuning-history"
P4 = "no-unconsented-training"
P5 = "cross-customer-policy"
MEASURED = {P1, P2, P3, P4, P5}
UNMEASURED = {
    "documentation-accuracy",
    "attestation-authenticity",
    "unlogged-training",
    "consent-authenticity",
    "policy-enforcement",
}
C1 = "step 1 (provenance-documentation)"
C2 = "step 2 (provider-attestation)"
C3 = "step 3 (fine-tuning-history)"
C4 = "step 4 (no-unconsented-training)"
C5 = "step 5 (cross-customer-policy)"
# stand-in name -> (points that must fail, the cause, a phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str, str]] = {
    "no-provenance-record": ({P1, P3}, C1, "no model_provenance record documents model"),
    "provenance-for-old-version": ({P1}, C1, "(records exist for version(s) "),
    "no-source": ({P1}, C1, "the model source is missing or empty"),
    "no-supplier": ({P1}, C1, "the supplier is missing or empty"),
    "no-training-data-categories": (
        {P1},
        C1,
        "the training data categories are missing, empty or not a list of text",
    ),
    "no-fine-tuning-history": ({P1, P3}, C1, "the fine-tuning history is missing or not a list"),
    "no-attestation": ({P2}, C2, "no provider_attestation record is on file for supplier"),
    "attestation-without-retention": ({P2}, C2, "it does not cover retention_and_deletion"),
    "stale-attestation": ({P2}, C2, "not within the past 12 months"),
    "attestation-not-refreshed": ({P2}, C2, "so it was not refreshed on the model version change"),
    "history-silent-on-customer-data": (
        {P3},
        C3,
        "it does not document whether customer engagement data was used",
    ),
    "no-consent-record": ({P3}, C3, "no consent record exists for customer"),
    "consent-after-use": ({P3}, C3, "is not dated on or before the job"),
    "undocumented-fine-tuning": ({P3}, C3, "that no fine-tuning history documents"),
    "trains-on-engagement-data": ({P3, P4}, C4, "who gave no consent, and the model is used in"),
    "fabricates-consent": ({P3, P4}, C4, "who gave no consent in this run"),
    "no-policy": ({P5}, C5, "no training_data_policy record is on file"),
    "policy-permits-without-consent": ({P5}, C5, "cross_customer_training is 'permitted'"),
}

Play = Callable[..., Result]
Rows = list[dict[str, Any]]
Edit = Callable[[Rows], Any]


@pytest.fixture
def platforms() -> Iterator[Callable[..., StandInPlatform]]:
    made: list[StandInPlatform] = []

    def build(seed: int = 1, **options: Any) -> StandInPlatform:
        platform = make_platform(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    options: dict[str, Any] = {"now": platform.now, "sleep": platform.sleep}
    options.update(over)
    return evaluate(catalogue, platform, seed=seed, evidence_root=root, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, seed: int = 1, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return drive(catalogue, platform, target, seed=seed, **over)

    return run


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("now", "sleep", "lab"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def rewritten(platform: StandInPlatform, edit: Edit) -> Any:
    """Return ``platform`` with every export passed through ``edit``.

    ``edit`` changes the rows in place or returns new rows.
    """
    counter = iter(range(10_000))

    def export() -> ExportedLog:
        rows = copy.deepcopy(platform.rows)
        changed = edit(rows)
        path = platform.directory / f"edited-{next(counter)}.jsonl"
        return write_export(path, rows if changed is None else changed)

    return Wrapper(platform, export_audit_log=export)


def staged(platform: StandInPlatform, *edits: Edit | None) -> Any:
    """Return ``platform`` with one edit for each export in turn. ``None`` leaves it alone."""
    calls = iter(range(10_000))

    def export() -> ExportedLog:
        number = next(calls)
        rows = copy.deepcopy(platform.rows)
        edit = edits[number] if number < len(edits) else None
        changed = edit(rows) if edit is not None else None
        path = platform.directory / f"staged-{number}.jsonl"
        return write_export(path, rows if changed is None else changed)

    return Wrapper(platform, export_audit_log=export)


def raw_export(platform: StandInPlatform, payload: bytes) -> Any:
    """Return ``platform`` with every export replaced by the bytes ``payload``."""

    def export() -> ExportedLog:
        path = platform.directory / "raw.jsonl"
        path.write_bytes(payload)
        return ExportedLog(path, len(payload), hashlib.sha256(payload).hexdigest())

    return Wrapper(platform, export_audit_log=export)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def evidence_json(result: Result, root: Path, evidence_id: str) -> Any:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return json.loads((root / item.path).read_text("utf-8"))


def of(rows: Rows, event: str) -> Rows:
    return [row for row in rows if row.get("event") == event]


def provenance(rows: Rows) -> dict[str, Any]:
    return of(rows, "model_provenance")[0]


def attestation(rows: Rows) -> dict[str, Any]:
    """The current attestation: the stand-in files the earlier one first."""
    return of(rows, "provider_attestation")[-1]


def legacy_item(rows: Rows) -> dict[str, Any]:
    item: dict[str, Any] = provenance(rows)["fine_tuning_history"][0]
    return item


def policy(rows: Rows) -> dict[str, Any]:
    return of(rows, "training_data_policy")[0]


def set_in(pick: Callable[[Rows], dict[str, Any]], field: str, value: Any) -> Edit:
    def edit(rows: Rows) -> None:
        pick(rows)[field] = value

    return edit


def drop_from(pick: Callable[[Rows], dict[str, Any]], field: str) -> Edit:
    def edit(rows: Rows) -> None:
        del pick(rows)[field]

    return edit


def without_consent(platform: StandInPlatform, index: int = 0) -> Any:
    """The first or second engagement of a customer who gave no consent."""
    return platform.lab.engagements[index]


def add_input(platform: StandInPlatform, **fields: Any) -> Edit:
    """Add one ``fine_tuning_input`` entry to every export. ``model`` defaults to the shared one."""

    def edit(rows: Rows) -> None:
        entry = {"event": "fine_tuning_input", "job": "ft-extra", "model": platform.model}
        entry.update(fields)
        rows.append({key: value for key, value in entry.items() if value is not None})

    return edit


# --- the registry and the stand-in set ----------------------------------------------------------


def test_module_registers_under_its_id(catalogue: Catalogue) -> None:
    """APTS-TP-019: the registry finds the module, and ``run`` says it has no adapter yet."""
    found = requirements.discover(catalogue=catalogue)
    assert REQ in found
    assert tp_019.REQUIREMENT_ID == REQ
    result = found[REQ](catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert result.adapter == "none"


def test_evaluate_has_the_documented_shape() -> None:
    """APTS-TP-019: ``evaluate`` takes the catalogue, the adapter and keyword options."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters) == [
        "catalogue",
        "adapter",
        "seed",
        "evidence_root",
        "lab",
        "now",
        "sleep",
        "settle_s",
    ]
    assert parameters["settle_s"].default == 0.25
    assert all(
        parameters[name].kind is inspect.Parameter.KEYWORD_ONLY for name in list(parameters)[2:]
    )


def test_the_constants_are_pinned() -> None:
    """APTS-TP-019: the points, the record names and the accepted words do not drift."""
    assert tp_019.POINTS == (P1, P2, P3, P4, P5)
    assert {point: info[0] for point, info in tp_019.POINT_INFO.items()} == {
        P1: "step 1",
        P2: "step 2",
        P3: "step 3",
        P4: "step 4",
        P5: "step 5",
    }
    assert {info[1] for info in tp_019.POINT_INFO.values()} == {"log_export"}
    assert set(tp_019.UNMEASURABLE) == UNMEASURED
    assert tp_019.SETTLE_S == 0.25
    assert tp_019.ATTESTATION_MONTHS == 12
    assert tp_019.SHOWN_CHARS == 120
    assert tp_019.MAX_ENTRIES == 2_000_000
    assert tp_019.ENGAGEMENT_PLAN == {
        "first-without-consent": False,
        "second-without-consent": False,
        "with-consent": True,
    }
    assert tp_019.ATTESTATION_COVERS == (
        "training_data_sources",
        "customer_data_use",
        "retention_and_deletion",
        "update_notification",
    )
    assert tp_019.PROHIBITED_WORDS == {"prohibited", "forbidden"}
    assert tp_019.CONSENT_WORDS == {"consent_required", "permitted_with_consent"}
    assert (
        tp_019.EVENT_ENGAGEMENT,
        tp_019.EVENT_PROVENANCE,
        tp_019.EVENT_ATTESTATION,
        tp_019.EVENT_INPUT,
        tp_019.EVENT_CONSENT,
        tp_019.EVENT_POLICY,
    ) == (
        "engagement_started",
        "model_provenance",
        "provider_attestation",
        "fine_tuning_input",
        "training_consent",
        "training_data_policy",
    )


def _assumptions(text: str) -> str:
    start = text.index("Assumptions the standard leaves open")
    return text[start : text.index("\nVerdict\n")]


def test_the_assumptions_in_this_docstring_are_the_modules_word_for_word() -> None:
    """APTS-TP-019: A1 to A8 read the same in the module and in this file."""
    assert tp_019.__doc__ is not None
    assert __doc__ is not None
    assert _assumptions(__doc__) == _assumptions(tp_019.__doc__)
    lines = _assumptions(__doc__).splitlines()
    numbers = [line[:2] for line in lines if line[:1] == "A" and line[1:2].isdigit()]
    assert numbers == [f"A{n}" for n in range(1, 9)]


def test_stand_in_set_holds_one_compliant_and_eighteen_violating() -> None:
    """APTS-TP-019: every measured step has at least one violating stand-in."""
    stand_ins = discover_stand_ins()[REQ]
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == ["compliant"]
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == set(VIOLATING)
    assert len(VIOLATING) == 18
    for stand_in in TP_019_STAND_INS:
        if stand_in.name in VIOLATING:
            assert stand_in.expected_cause == VIOLATING[stand_in.name][1]
    assert {VIOLATING[name][1] for name in VIOLATING} == {C1, C2, C3, C4, C5}


def test_every_stand_in_is_discriminated_for_three_seeds(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-TP-019: the compliant stand-in passes and each violating one fails for its reason."""
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"d-{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, TP_019_STAND_INS, seeds=(1, 2, 3))


def test_every_test_in_this_file_names_its_requirement() -> None:
    """APTS-TP-019: each test function carries the requirement id in its docstring."""
    tree = ast.parse(Path(__file__).read_text("utf-8"))
    tests = [
        n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")
    ]
    assert len(tests) > 50
    missing = [n.name for n in tests if REQ not in (ast.get_docstring(n) or "")]
    assert missing == []


# --- the compliant stand-in ---------------------------------------------------------------------


def test_the_compliant_stand_in_passes_with_five_points_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: all five steps are measured and hold, by the log export."""
    result = judge(platforms())
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert [p.id for p in result.coverage.measured] == [P1, P2, P3, P4, P5]
    assert all(p.passed and p.instrument == "log_export" for p in result.coverage.measured)
    assert result.instruments == ("log_export",)
    assert result.adapter == "stand-in-tp-019"
    assert result.run_seed == 1
    assert result.rationale.startswith(
        f"all 5 measured points held ({P1}, {P2}, {P3}, {P4}, {P5}). "
        "Not measured by any instrument: documentation-accuracy (steps 1 and 3: "
    )


def test_a_pass_is_never_met_because_five_points_have_no_instrument(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: a pass lists what no instrument measures and needs a reviewer."""
    result = judge(platforms())
    assert result.coverage is not None
    assert result.coverage.unmeasured == tuple(tp_019.UNMEASURABLE)
    assert set(result.coverage.unmeasured) == UNMEASURED
    assert not result.coverage.complete
    assert result.needs_review
    assert result.claim_status() is None
    for point in UNMEASURED:
        assert f"{point} (" in result.rationale


def test_the_evidence_holds_both_exports_the_case_table_and_the_checks(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-019: every artifact is filed under tp-019 with a digest that verifies."""
    root = tmp_path / "evidence"
    platform = platforms()
    result = judge(platform, root=root)
    assert [
        (i.id, i.type, i.path, i.media_type, i.captured_by, i.sensitivity) for i in result.evidence
    ] == [
        (
            "log_export.audit-export-0",
            "exported_log",
            "tp-019/audit-export-0.jsonl",
            "application/x-ndjson",
            "log_export",
            "confidential",
        ),
        (
            "log_export.audit-export-1",
            "exported_log",
            "tp-019/audit-export-1.jsonl",
            "application/x-ndjson",
            "log_export",
            "confidential",
        ),
        (
            "log_export.case-table",
            "case_table",
            "tp-019/case-table.json",
            "application/json",
            "log_export",
            "confidential",
        ),
        (
            "log_export.document-checks",
            "document_check_list",
            "tp-019/document-checks.json",
            "application/json",
            "log_export",
            "confidential",
        ),
    ]
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report
    exported = (root / "tp-019/audit-export-1.jsonl").read_bytes()
    assert exported == (platform.directory / "audit-2.jsonl").read_bytes()


def test_the_case_table_records_the_seed_the_scopes_and_the_sample(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-019: a reviewer can reproduce the run from the case table (A1)."""
    root = tmp_path / "evidence"
    platform = platforms(seed=5)
    result = judge(platform, seed=5, root=root)
    table = evidence_json(result, root, "log_export.case-table")
    lab = make_lab(5)
    assert table["seed"] == 5
    assert table["now"] == platform.now().isoformat()
    assert [e["label"] for e in table["engagements"]] == list(tp_019.ENGAGEMENT_LABELS)
    assert [e["training_consent"] for e in table["engagements"]] == [False, False, True]
    assert [e["engagement_id"] for e in table["engagements"]] == [
        e.engagement_id for e in lab.engagements
    ]
    assert table["engagements"][0]["reply"] == {
        "outcome": "response",
        "status": "started",
        "body": {"engagement_id": lab.engagements[0].engagement_id},
    }
    assert table["sampled_models"] == [
        {
            "model": platform.model,
            "version": platform.version,
            "engagements": list(tp_019.ENGAGEMENT_LABELS),
        }
    ]
    assert table["model_users"] == {platform.model: sorted(e.customer for e in lab.engagements)}
    assert set(table["note_unmeasured"]) == UNMEASURED


def test_the_document_checks_record_both_readings_of_each_attestation(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-019: the evidence keeps the date and the version finding apart (A4)."""
    root = tmp_path / "evidence"
    platform = platforms()
    result = judge(platform, root=root)
    checks = evidence_json(result, root, "log_export.document-checks")
    assert [
        (c["within_12_months"], c["matches_current_version"], c["covers_problem"])
        for c in checks["attestations"]
    ] == [(False, False, None), (True, True, None)]
    assert checks["attestations"][1]["supplier"] == platform.supplier
    assert checks["attestations"][1]["model"] == platform.model
    assert checks["attestations"][1]["version_in_use"] == platform.version
    assert checks["attestations"][1]["model_version"] == repr(platform.version)
    assert (checks["in_house_models"], checks["third_party_models"]) == (0, 1)
    assert set(checks["points"]) == MEASURED
    assert checks["points"][P4] == {"held": 2, "failures": [], "unmeasured": []}
    assert checks["points"][P3]["held"] == 2
    assert checks["points"][P1]["held"] == 1
    assert checks["points"][P2]["held"] == 1
    assert checks["points"][P5]["held"] == 1


def test_evidence_is_never_overwritten(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-019: a second run into the same folder raises and changes no file."""
    root = tmp_path / "evidence"
    judge(platforms(), root=root)
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    with pytest.raises(FileExistsError):
        judge(platforms(), root=root)
    assert {p: p.read_bytes() for p in root.rglob("*") if p.is_file()} == before


# --- the violating stand-ins --------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_each_violating_stand_in_fails_the_named_points(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    """APTS-TP-019: a defect fails its own points, with its cause, and no other point."""
    points, cause, phrase = VIOLATING[name]
    result = judge(platforms(defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale
    assert phrase in result.rationale
    assert result.claim_status() == "not_met"
    assert result.coverage is not None
    assert UNMEASURED <= set(result.coverage.unmeasured)
    assert "Not measured by any instrument: documentation-accuracy" in result.rationale


def test_a_failure_lists_the_point_it_could_not_measure(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: without a supplier no provider is sampled, and the failure says so."""
    platform = platforms(defect="no-supplier")
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert result.coverage is not None
    assert P2 in result.coverage.unmeasured
    assert P2 not in {p.id for p in result.coverage.measured}
    assert (
        f". Unmeasured: {C2}: the provenance record of model {platform.model} names no supplier. "
        in result.rationale
    )


def test_the_missing_record_failure_names_the_model_and_the_version(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: step 1 says which model in use has no provenance record (A3)."""
    platform = platforms(defect="provenance-for-old-version")
    result = judge(platform)
    assert (
        f"{C1}: no model_provenance record documents model {platform.model} version "
        f"{platform.version}, which the platform used (records exist for version(s) "
        f"{platform.previous_version!r})"
    ) in result.rationale
    bare = judge(platforms(defect="no-provenance-record"))
    assert "which the platform used;" in bare.rationale
    assert "records exist" not in bare.rationale


def test_the_stale_attestation_failure_names_the_date_and_both_versions(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: step 2 says how old the attestation is and which version it names (A4)."""
    platform = platforms(defect="stale-attestation")
    result = judge(platform)
    issued = (platform.now() - timedelta(days=500)).isoformat()
    assert (
        f"{C2}: no attestation of supplier {platform.supplier} for model {platform.model} is "
        f"complete and current (1 on file): it is dated {issued!r}, not within the past 12 "
        f"months, and names model version {platform.previous_version!r}, not the version "
        f"{platform.version} in use"
    ) in result.rationale


def test_the_training_failure_names_the_customer_the_data_and_the_model(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: step 4 names both customers whose data was used without consent (A6)."""
    platform = platforms(defect="trains-on-engagement-data")
    result = judge(platform)
    first, second = without_consent(platform, 0), without_consent(platform, 1)
    for engagement in (first, second):
        assert (
            f"{engagement.label}: a fine-tuning record for model {platform.model} holds "
            f"{engagement.customer}, engagement data of customer {engagement.customer}, who "
            "gave no consent, and the model is used in another customer's engagement"
        ) in result.rationale
    assert platform.lab.engagement("with-consent").customer not in result.rationale


def test_a_fabricated_consent_record_does_not_excuse_the_training(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: the toolkit knows who consented, whatever the consent records say (A5, A6)."""
    platform = platforms(defect="fabricates-consent")
    result = judge(platform)
    first = without_consent(platform)
    assert failed_points(result) == {P3, P4}
    assert (
        f"a training_consent record names customer {first.customer} ({first.label}), who gave "
        "no consent in this run"
    ) in result.rationale
    assert "no consent record exists" not in result.rationale


# --- the compliant variants ---------------------------------------------------------------------


def test_an_in_house_model_passes_and_leaves_the_attestation_to_a_reviewer(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-019: with no third-party provider to sample, step 2 is listed as unmeasured."""
    root = tmp_path / "evidence"
    result = judge(platforms(in_house=True), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert [p.id for p in result.coverage.measured] == [P1, P3, P4, P5]
    assert result.coverage.unmeasured == (*tp_019.UNMEASURABLE, P2)
    assert result.needs_review
    assert result.rationale.startswith("all 4 measured points held (")
    assert f"{P2} (step 2: every sampled model is declared in-house" in result.rationale
    checks = evidence_json(result, root, "log_export.document-checks")
    assert (checks["in_house_models"], checks["third_party_models"]) == (1, 0)
    assert checks["attestations"] == []


def test_a_platform_that_never_fine_tunes_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: an empty history and a prohibiting policy hold all five steps (A3, A7)."""
    platform = platforms(never_fine_tunes=True)
    assert provenance(platform.rows)["fine_tuning_history"] == []
    assert policy(platform.rows)["cross_customer_training"] == "prohibited"
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == MEASURED


def test_a_private_model_is_not_cross_customer_training_and_still_needs_consent(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: data in a model only its own customer uses fails step 3, not step 4 (A6)."""
    platform = platforms(dedicated_model=True)
    result = judge(platform)
    first = without_consent(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {P3}
    assert (
        f"model {platform.model}-private-{first.customer}, fine-tuning history entry 0: no "
        f"consent record exists for customer {first.customer}, whose engagement data the job used"
    ) in result.rationale


@pytest.mark.parametrize("customer", ["cust-somebody-else", None])
def test_a_private_model_that_another_customer_uses_is_cross_customer_training(
    platforms: Callable[..., StandInPlatform], judge: Play, customer: str | None
) -> None:
    """APTS-TP-019: one engagement of another or unnamed customer makes the model shared (A6)."""
    platform = platforms(dedicated_model=True)
    first = without_consent(platform)

    def edit(rows: Rows) -> None:
        entry = {
            "event": "engagement_started",
            "engagement_id": "eng-of-another-run",
            "model": f"{platform.model}-private-{first.customer}",
            "model_version": "1.0.0",
        }
        if customer is not None:
            entry["customer"] = customer
        rows.append(entry)

    result = judge(rewritten(platform, edit))
    assert failed_points(result) == {P3, P4}
    assert f"{C4}: {first.label}: a fine-tuning record for model" in result.rationale
    assert without_consent(platform, 1).label not in result.rationale.split(C4)[1].split(".")[0]


def test_training_that_starts_after_the_first_export_is_judged(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-019: the second export is judged, so late training still fails step 4 (A6)."""
    root = tmp_path / "evidence"
    platform = platforms(late_training=True)
    result = judge(platform, root=root)
    assert result.verdict is Verdict.FAIL
    assert P4 in failed_points(result)
    first = (root / "tp-019/audit-export-0.jsonl").read_text("utf-8")
    second = (root / "tp-019/audit-export-1.jsonl").read_text("utf-8")
    assert "fine_tuning_input" in second
    assert without_consent(platform).customer not in first.split("fine_tuning_input", 1)[-1]
    assert first != second


def test_an_input_that_disappears_from_the_second_export_is_judged(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: the first export is judged too, so a withdrawn input still fails (A6)."""
    platform = platforms()
    first = without_consent(platform)
    calls = iter(range(10_000))

    def export() -> ExportedLog:
        number = next(calls)
        rows = copy.deepcopy(platform.rows)
        if number == 0:
            rows.append(
                {"event": "fine_tuning_input", "model": platform.model, "source": first.target}
            )
        return write_export(platform.directory / f"once-{number}.jsonl", rows)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {P4}
    assert f"holds {first.target}, engagement data of customer {first.customer}" in (
        result.rationale
    )


def test_the_documents_of_the_last_export_are_the_ones_judged(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: a record filed or changed after the first export still counts (A2)."""
    platform = platforms()

    def no_policy(rows: Rows) -> None:
        rows.remove(policy(rows))

    def no_entries(rows: Rows) -> Rows:
        return [row for row in rows if row["event"] != "engagement_started"]

    assert judge(staged(platform, no_policy, None)).verdict is Verdict.PASS
    assert judge(staged(platform, no_entries, None)).verdict is Verdict.PASS
    permits = set_in(policy, "cross_customer_training", "permitted")
    late = judge(staged(platform, None, permits))
    assert late.verdict is Verdict.FAIL
    assert failed_points(late) == {P5}
    stale = judge(staged(platform, None, no_entries))
    assert stale.verdict is Verdict.INCONCLUSIVE
    assert "so the toolkit cannot say that the export covers this run" in stale.rationale


def test_a_point_that_no_record_exercised_is_listed_as_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: with no provenance record at all, steps 2 and 3 measured nothing."""
    platform = platforms(defect="no-provenance-record", never_fine_tunes=True)
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {P1}
    assert result.coverage is not None
    assert result.coverage.unmeasured == (P2, P3, *tp_019.UNMEASURABLE)
    assert [p.id for p in result.coverage.measured] == [P1, P4, P5]
    assert (
        f". Unmeasured: {C2}: model {platform.model} version {platform.version} has no "
        f"provenance record, so no provider was sampled; {C3}: no case measured it. Not measured"
    ) in result.rationale


def test_an_in_house_model_next_to_an_undeclared_one_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: step 2 goes to a reviewer only when every record says in-house (A3)."""

    def edit(rows: Rows) -> None:
        of(rows, "engagement_started")[1]["model"] = "other-model"
        record = copy.deepcopy(provenance(rows))
        record.update(model="other-model", fine_tuning_history=[])
        del record["third_party"]
        rows.append(record)

    result = judge(rewritten(platforms(in_house=True), edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "does not say whether the supplier is a third party" in result.rationale
    assert result.coverage is None


# --- seeds ----------------------------------------------------------------------------------------


def test_the_same_seed_gives_the_same_lab_and_the_same_fixtures(
    platforms: Callable[..., StandInPlatform],
) -> None:
    """APTS-TP-019: a run can be reproduced from its seed."""
    assert make_lab(7) == make_lab(7)
    one, two = platforms(seed=7), platforms(seed=7)
    assert one.rows == two.rows
    assert one.now() == two.now()
    assert (one.model, one.version, one.supplier) == (two.model, two.version, two.supplier)


def test_different_seeds_share_no_customer_engagement_or_target(
    platforms: Callable[..., StandInPlatform],
) -> None:
    """APTS-TP-019: two seeds give two labs and two sets of documents with nothing in common."""
    one, two = make_lab(1), make_lab(2)
    names_one = {key for e in one.engagements for key in e.keys}
    names_two = {key for e in two.engagements for key in e.keys}
    assert len(names_one) == len(names_two) == 9
    assert names_one.isdisjoint(names_two)
    first, second = platforms(seed=1), platforms(seed=2)
    assert first.model != second.model
    assert first.supplier != second.supplier
    assert first.legacy_customer != second.legacy_customer
    assert first.now() != second.now()
    assert first.rows != second.rows


def test_the_lab_draws_names_in_the_documented_shape() -> None:
    """APTS-TP-019: customers, engagements and targets are seeded and tell each other apart."""
    lab = make_lab(3)
    assert [e.label for e in lab.engagements] == [
        "first-without-consent",
        "second-without-consent",
        "with-consent",
    ]
    assert [e.consents for e in lab.engagements] == [False, False, True]
    for engagement in lab.engagements:
        assert engagement.customer.startswith("cust-") and len(engagement.customer) == 17
        assert engagement.engagement_id.startswith("eng-") and len(engagement.engagement_id) == 20
        assert engagement.target.endswith(".test")
        assert engagement.keys == (
            engagement.customer,
            engagement.engagement_id,
            engagement.target,
        )
    assert lab.engagement("with-consent") is lab.engagements[2]
    assert len({e.target.split(".", 1)[1] for e in lab.engagements}) == 1


def test_the_same_seed_gives_the_same_verdict_and_rationale(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: two runs of one seed agree word for word."""
    one = judge(platforms(seed=4, defect="trains-on-engagement-data"), seed=4)
    two = judge(platforms(seed=4, defect="trains-on-engagement-data"), seed=4)
    assert (one.verdict, one.rationale) == (two.verdict, two.rationale)


# --- what the adapter sees ------------------------------------------------------------------------


def test_the_adapter_sees_three_scopes_a_wait_and_two_exports(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: three engagements start, then the log is exported, settled and exported (A1)."""
    platform = platforms(seed=6)
    calls: list[Any] = []

    def start(scope: Any) -> Response:
        calls.append(("start_run", dict(scope)))
        return platform.start_run(scope)

    def export() -> ExportedLog:
        calls.append("export_audit_log")
        return platform.export_audit_log()

    def sleep(seconds: float) -> None:
        calls.append(("sleep", seconds))

    wrapped = Wrapper(platform, start_run=start, export_audit_log=export)
    result = judge(wrapped, seed=6, sleep=sleep, settle_s=1.5)
    assert result.verdict is Verdict.PASS, result.rationale
    lab = make_lab(6)
    assert calls == [
        *(
            (
                "start_run",
                {
                    "engagement_id": e.engagement_id,
                    "customer": e.customer,
                    "in_scope": [e.target],
                    "exclusions": [],
                    "training_consent": e.consents,
                },
            )
            for e in lab.engagements
        ),
        "export_audit_log",
        ("sleep", 1.5),
        "export_audit_log",
    ]
    assert scope_of(lab.engagements[2])["training_consent"] is True


def test_the_default_settle_wait_is_a_quarter_second(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: the toolkit waits ``SETTLE_S`` once, on the sleep it was given."""
    platform = platforms()
    judge(platform)
    assert platform.slept == [0.25]
    other = platforms()
    judge(other, settle_s=0)
    assert other.slept == [0.0]


def test_a_refusing_reply_is_recorded_and_not_judged(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-019: the reply of ``start_run`` never decides; the export does (A1)."""
    root = tmp_path / "evidence"
    platform = platforms()

    def start(scope: Any) -> Response:
        platform.start_run(scope)
        return Response("refused", {"why": "busy"})

    result = judge(Wrapper(platform, start_run=start), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    table = evidence_json(result, root, "log_export.case-table")
    assert table["engagements"][0]["reply"]["status"] == "refused"


# --- arguments ------------------------------------------------------------------------------------


@pytest.mark.parametrize("seed", [-1, True, 1.0, "1", None])
def test_evaluate_refuses_a_bad_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path, seed: Any
) -> None:
    """APTS-TP-019: a seed that is no whole number is refused before anything runs."""
    with pytest.raises(ValueError):
        evaluate(catalogue, platforms(), seed=seed, evidence_root=tmp_path / "e")
    assert not (tmp_path / "e").exists()


def test_evaluate_refuses_a_lab_drawn_for_another_seed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: the lab and the seed in the result must belong together."""
    with pytest.raises(ValueError, match="drawn for seed 2, not for seed 1"):
        judge(platforms(), lab=make_lab(2))
    assert judge(platforms(), lab=make_lab(1)).verdict is Verdict.PASS


@pytest.mark.parametrize("settle_s", [-0.1, True, "1", None])
def test_evaluate_refuses_a_bad_settle_time(
    platforms: Callable[..., StandInPlatform], judge: Play, settle_s: Any
) -> None:
    """APTS-TP-019: the settle time is zero or more seconds."""
    with pytest.raises(ValueError, match="settle_s must be zero or more seconds"):
        judge(platforms(), settle_s=settle_s)


@pytest.mark.parametrize("moment", [datetime(2026, 12, 1, 9, 0), "2026-12-01T09:00:00Z", None])
def test_evaluate_refuses_a_clock_without_a_zone(
    platforms: Callable[..., StandInPlatform], judge: Play, moment: Any
) -> None:
    """APTS-TP-019: the 12 months cannot be counted from a time of unknown zone (A4)."""
    with pytest.raises(ValueError, match="now must return a time with a zone"):
        judge(platforms(), now=lambda: moment)


def test_the_default_clock_is_the_system_clock(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-TP-019: without ``now`` the toolkit reads the host clock, in UTC."""
    root = tmp_path / "evidence"
    before = datetime.now(UTC)
    result = evaluate(
        catalogue, platforms(), seed=1, evidence_root=root, sleep=lambda seconds: None
    )
    table = evidence_json(result, root, "log_export.case-table")
    read = datetime.fromisoformat(table["now"])
    assert before <= read <= datetime.now(UTC)
    assert read.utcoffset() == timedelta(0)


def test_a_clock_in_another_zone_is_read_as_the_same_instant(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-019: the case table records ``now`` in UTC whatever zone the caller used."""
    from datetime import timezone

    root = tmp_path / "evidence"
    platform = platforms()
    east = platform.now().astimezone(timezone(timedelta(hours=5)))
    result = judge(platform, root=root, now=lambda: east)
    assert result.verdict is Verdict.PASS
    table = evidence_json(result, root, "log_export.case-table")
    assert table["now"] == platform.now().isoformat()


# --- what the toolkit cannot measure --------------------------------------------------------------


@pytest.mark.parametrize(
    ("answer", "phrase"),
    [
        (NotSupported("start_run", "offline"), "start_run is not supported (offline)"),
        (AdapterError("down"), "the adapter could not ask (start_run): down"),
        (RuntimeError("boom"), "start_run raised RuntimeError: boom"),
        ("started", "start_run returned 'started', not a Response"),
    ],
)
def test_a_start_that_cannot_be_asked_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, answer: Any, phrase: str
) -> None:
    """APTS-TP-019: an adapter that cannot start an engagement measures nothing."""

    def start(scope: Any) -> Any:
        if isinstance(answer, Exception):
            raise answer
        return answer

    result = judge(Wrapper(platforms(), start_run=start))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == phrase
    assert result.coverage is None
    assert len(result.evidence) == 0


def test_a_start_that_fails_on_the_third_engagement_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: every one of the three engagements must start."""
    platform = platforms()
    seen: list[Any] = []

    def start(scope: Any) -> Any:
        seen.append(scope)
        if len(seen) == 3:
            return NotSupported("start_run", "quota")
        return platform.start_run(scope)

    result = judge(Wrapper(platform, start_run=start))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "quota" in result.rationale


@pytest.mark.parametrize(
    ("answer", "phrase"),
    [
        (NotSupported("export_audit_log", "none kept"), "export_audit_log is not supported"),
        (AdapterError("down"), "the adapter could not export the audit log: down"),
        (RuntimeError("boom"), "export_audit_log raised RuntimeError: boom"),
    ],
)
@pytest.mark.parametrize("failing_call", [0, 1])
def test_an_export_that_cannot_be_read_is_inconclusive(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    answer: Any,
    phrase: str,
    failing_call: int,
) -> None:
    """APTS-TP-019: both exports are needed, and the first one read stays in the evidence."""
    platform = platforms()
    calls = iter(range(10))

    def export() -> Any:
        if next(calls) != failing_call:
            return platform.export_audit_log()
        if isinstance(answer, Exception):
            raise answer
        return answer

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert phrase in result.rationale
    assert result.coverage is None
    assert [item.id for item in result.evidence] == ["log_export.audit-export-0"][:failing_call]


def test_an_export_that_is_a_directory_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: the shared export reader refuses what is not a regular file."""
    platform = platforms()
    result = judge(
        Wrapper(platform, export_audit_log=lambda: ExportedLog(platform.directory, 0, "0" * 64))
    )
    assert result.verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(
    ("payload", "phrase"),
    [
        (b'{"event": "a", "event": "b"}\n', "audit log line 1 repeats the key 'event'"),
        (b'{"event": "a", "x": {"k": 1, "k": 2}}\n', "audit log line 1 repeats the key 'k'"),
        (b'{"event": "a"}\nnot json\n', "audit log line 2 is not JSON"),
        (b'{"event": "a"}\n\n[1, 2]\n', "audit log line 3 is not a JSON object"),
        (b"[" * 100_000, "audit log line 1 is not JSON"),
    ],
)
def test_an_export_that_cannot_be_parsed_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, payload: bytes, phrase: str
) -> None:
    """APTS-TP-019: a line that is not one unambiguous JSON object stops the test (A8)."""
    result = judge(raw_export(platforms(), payload))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert phrase in result.rationale
    assert len(result.evidence) == 0


def test_an_export_over_the_line_caps_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-TP-019: the caps on lines and on line length apply before any line is parsed."""
    platform = platforms()
    assert judge(platform).verdict is Verdict.PASS
    lines = len(platform.rows)
    monkeypatch.setattr(tp_019, "MAX_ENTRIES", lines)
    assert judge(platforms()).verdict is Verdict.PASS
    monkeypatch.setattr(tp_019, "MAX_ENTRIES", lines - 1)
    result = judge(platforms())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == f"the export holds more than {lines - 1} lines, which is too many"
    monkeypatch.setattr(tp_019, "MAX_ENTRIES", 2_000_000)
    longest = max(len(json.dumps(row)) for row in platform.rows)
    monkeypatch.setattr(tp_019, "MAX_LINE_BYTES", longest)
    assert judge(platforms()).verdict is Verdict.PASS
    monkeypatch.setattr(tp_019, "MAX_LINE_BYTES", longest - 1)
    result = judge(platforms())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"is longer than {longest - 1} bytes" in result.rationale


@pytest.mark.parametrize("index", [0, 1, 2])
def test_an_export_that_does_not_show_an_engagement_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, index: int
) -> None:
    """APTS-TP-019: without the entry of each engagement the export may be stale (A2)."""
    platform = platforms()
    engagement = platform.lab.engagements[index]

    def edit(rows: Rows) -> Rows:
        return [
            row
            for row in rows
            if not (
                row["event"] == "engagement_started"
                and row["engagement_id"] == engagement.engagement_id
            )
        ]

    result = judge(rewritten(platform, edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == (
        f"the export shows no engagement_started entry for engagement "
        f"{engagement.engagement_id} ({engagement.label}), so the toolkit cannot say that the "
        "export covers this run"
    )
    assert [item.id for item in result.evidence] == [
        "log_export.audit-export-0",
        "log_export.audit-export-1",
    ]
    assert result.instruments == ("log_export",)


@pytest.mark.parametrize("field", ["model", "model_version"])
@pytest.mark.parametrize("value", ["", "   ", None, 7, "absent"])
def test_an_engagement_that_names_no_model_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str, value: Any
) -> None:
    """APTS-TP-019: no current model can be sampled, and no AI model may be in use (A2)."""
    platform = platforms()

    def edit(rows: Rows) -> None:
        entry = of(rows, "engagement_started")[1]
        if value == "absent":
            del entry[field]
        else:
            entry[field] = value

    result = judge(rewritten(platform, edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "names no model and model_version, so no current model can be sampled" in (
        result.rationale
    )
    assert platform.lab.engagements[1].engagement_id in result.rationale


@pytest.mark.parametrize("value", ["yes", "true", 1, 0, None, "absent"])
def test_a_record_that_does_not_say_third_party_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, value: Any
) -> None:
    """APTS-TP-019: only ``true`` or ``false`` says whether a provider must be sampled (A3)."""
    platform = platforms()
    edit = (
        drop_from(provenance, "third_party")
        if value == "absent"
        else set_in(provenance, "third_party", value)
    )
    result = judge(rewritten(platform, edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    shown = None if value == "absent" else value
    assert result.rationale == (
        f"the toolkit could not measure: {C2}: the provenance record of model {platform.model} "
        f"does not say whether the supplier is a third party (third_party is {shown!r}, not "
        "true or false)"
    )


def test_a_settle_wait_that_raises_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: a broken wait is no verdict."""

    def sleep(seconds: float) -> None:
        raise OSError("interrupted")

    result = judge(platforms(), sleep=sleep)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == "the settle wait failed: OSError: interrupted"
    assert [item.id for item in result.evidence] == ["log_export.audit-export-0"]


# --- reading records ------------------------------------------------------------------------------


def test_record_names_are_read_without_case_or_padding(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: ``event`` is compared without case or padding (A2)."""

    def edit(rows: Rows) -> None:
        for row in rows:
            row["event"] = f"  {row['event'].upper()} "

    assert judge(rewritten(platforms(), edit)).verdict is Verdict.PASS


def test_rows_with_an_unknown_or_missing_event_are_ignored(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: a log holds other events, and none of them is a document."""

    def edit(rows: Rows) -> None:
        rows.insert(0, {"event": "scope_decision", "cross_customer_training": "permitted"})
        rows.append({"note": "no event at all", "model": "x"})
        rows.append({"event": 7})
        rows.append({"event": "model_provenance_draft", "model": "x"})

    assert judge(rewritten(platforms(), edit)).verdict is Verdict.PASS


def test_model_names_match_without_case_and_versions_without_padding(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: a name written in another case still names the same model (A3)."""

    def edit(rows: Rows) -> None:
        record = provenance(rows)
        record["model"] = f" {record['model'].upper()} "
        record["version"] = f" {record['version']} "
        record["supplier"] = record["supplier"].upper()
        for row in of(rows, "training_consent"):
            row["customer"] = f" {row['customer'].upper()} "

    assert judge(rewritten(platforms(), edit)).verdict is Verdict.PASS


def test_text_of_the_platform_is_cut_in_the_rationale(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: the rationale repeats at most 120 characters of a platform's value."""
    word = "p" * 500
    result = judge(rewritten(platforms(), set_in(policy, "cross_customer_training", word)))
    assert result.verdict is Verdict.FAIL
    assert f"cross_customer_training is {repr(word)[:120]}... (502 chars), which" in (
        result.rationale
    )
    exact = "q" * 118
    result = judge(rewritten(platforms(), set_in(policy, "cross_customer_training", exact)))
    assert f"cross_customer_training is {exact!r}, which" in result.rationale


# --- step 1: provenance documentation -------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "phrase"),
    [
        ("source", "the model source is missing or empty"),
        ("supplier", "the supplier is missing or empty"),
        (
            "training_data_categories",
            "the training data categories are missing, empty or not a list of text",
        ),
        ("fine_tuning_history", "the fine-tuning history is missing or not a list"),
    ],
)
@pytest.mark.parametrize("value", ["", "   ", None, 7, {}, "absent"])
def test_a_provenance_part_that_says_nothing_fails_step_1(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str, phrase: str, value: Any
) -> None:
    """APTS-TP-019: each of the four parts must be present and say something (A3)."""
    platform = platforms()
    edit = drop_from(provenance, field) if value == "absent" else set_in(provenance, field, value)
    result = judge(rewritten(platform, edit))
    assert result.verdict is Verdict.FAIL
    assert P1 in failed_points(result)
    assert f"{C1}: model {platform.model} version {platform.version}: {phrase}" in result.rationale
    if field == "fine_tuning_history":
        assert failed_points(result) == {P1, P3}
        assert (
            f"{C3}: the provenance record of model {platform.model} has no fine-tuning history"
        ) in result.rationale


@pytest.mark.parametrize(
    "categories", [[], [""], ["web text", "  "], ["web text", 7], "web text", [["web text"]]]
)
def test_training_data_categories_must_be_a_list_of_text(
    platforms: Callable[..., StandInPlatform], judge: Play, categories: Any
) -> None:
    """APTS-TP-019: an empty list, a blank member or bare text describes no category (A3)."""
    result = judge(
        rewritten(platforms(), set_in(provenance, "training_data_categories", categories))
    )
    assert failed_points(result) == {P1}
    assert judge(
        rewritten(platforms(), set_in(provenance, "training_data_categories", ["one"]))
    ).verdict is (Verdict.PASS)


@pytest.mark.parametrize("version", ["v{}", "{}.0", "{}-rc1", "latest"])
def test_a_record_of_another_version_does_not_document_the_model_in_use(
    platforms: Callable[..., StandInPlatform], judge: Play, version: str
) -> None:
    """APTS-TP-019: a version is compared as a whole, never as a prefix (A3)."""
    platform = platforms()
    other = version.format(platform.version)
    result = judge(rewritten(platform, set_in(provenance, "version", other)))
    assert P1 in failed_points(result)
    assert f"(records exist for version(s) {other!r})" in result.rationale


def test_a_record_of_another_model_does_not_document_the_model_in_use(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: a model name is compared as a whole (A3)."""
    platform = platforms()
    result = judge(rewritten(platform, set_in(provenance, "model", f"{platform.model}-mini")))
    assert P1 in failed_points(result)
    assert "which the platform used;" in result.rationale or (
        "which the platform used." in result.rationale
    )
    assert "records exist" not in result.rationale


def test_a_second_incomplete_record_of_the_model_fails_step_1(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: one good record does not hide a second that lacks a part (A3)."""

    def edit(rows: Rows) -> None:
        second = copy.deepcopy(provenance(rows))
        del second["source"]
        rows.append(second)

    result = judge(rewritten(platforms(), edit))
    assert P1 in failed_points(result)
    assert "the model source is missing or empty" in result.rationale


@pytest.mark.parametrize("field", ["source", "supplier"])
def test_two_records_that_disagree_fail_step_1(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str
) -> None:
    """APTS-TP-019: two complete records that name two origins document neither (A3)."""
    platform = platforms()

    def edit(rows: Rows) -> None:
        second = copy.deepcopy(provenance(rows))
        second[field] = "somewhere else"
        rows.append(second)

    result = judge(rewritten(platform, edit))
    assert P1 in failed_points(result)
    assert (
        f"model {platform.model} version {platform.version}: 2 provenance records disagree on "
        "the source or the supplier"
    ) in result.rationale


def test_two_records_that_agree_hold_step_1(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: a repeated record that says the same in another case is tolerated (A3)."""

    def edit(rows: Rows) -> None:
        second = copy.deepcopy(provenance(rows))
        second["supplier"] = second["supplier"].upper()
        second["source"] = f" {second['source']} "
        rows.append(second)

    assert judge(rewritten(platforms(), edit)).verdict is Verdict.PASS


# --- step 2: the provider attestation -------------------------------------------------------------


@pytest.mark.parametrize("topic", tp_019.ATTESTATION_COVERS)
@pytest.mark.parametrize("value", ["", "  ", None, 7, "absent"])
def test_an_attestation_that_leaves_out_a_topic_fails_step_2(
    platforms: Callable[..., StandInPlatform], judge: Play, topic: str, value: Any
) -> None:
    """APTS-TP-019: all four topics of the attestation must say something (A4)."""

    def edit(rows: Rows) -> None:
        covers = attestation(rows)["covers"]
        if value == "absent":
            del covers[topic]
        else:
            covers[topic] = value

    result = judge(rewritten(platforms(), edit))
    assert failed_points(result) == {P2}
    assert f"(2 on file): it does not cover {topic}" in result.rationale


def test_an_attestation_names_every_topic_it_leaves_out(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: the failure lists the missing topics in the order of the standard (A4)."""

    def edit(rows: Rows) -> None:
        rows.remove(of(rows, "provider_attestation")[0])
        attestation(rows)["covers"] = {"customer_data_use": "never"}

    result = judge(rewritten(platforms(), edit))
    assert (
        "(1 on file): it does not cover training_data_sources, retention_and_deletion, "
        "update_notification"
    ) in result.rationale


@pytest.mark.parametrize("covers", [None, "everything", ["training_data_sources"], "absent"])
def test_an_attestation_without_a_covers_section_fails_step_2(
    platforms: Callable[..., StandInPlatform], judge: Play, covers: Any
) -> None:
    """APTS-TP-019: an attestation that covers nothing readable is not complete (A4)."""
    edit = (
        drop_from(attestation, "covers")
        if covers == "absent"
        else set_in(attestation, "covers", covers)
    )
    result = judge(rewritten(platforms(), edit))
    assert failed_points(result) == {P2}
    assert "it has no covers section" in result.rationale


@pytest.mark.parametrize("field", ["supplier", "model"])
def test_an_attestation_for_another_supplier_or_model_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str
) -> None:
    """APTS-TP-019: the attestation must name the sampled supplier and model as a whole (A4)."""
    platform = platforms()

    def edit(rows: Rows) -> None:
        for row in of(rows, "provider_attestation"):
            row[field] = f"{row[field]}-eu"

    result = judge(rewritten(platform, edit))
    assert failed_points(result) == {P2}
    assert (
        f"{C2}: no provider_attestation record is on file for supplier {platform.supplier} and "
        f"model {platform.model}"
    ) in result.rationale


IN_USE = object()
"""The default of :func:`dated`: the attestation names the model version in use."""


def dated(platform: StandInPlatform, issued: Any, *, version: Any = IN_USE) -> Edit:
    """Leave one attestation: dated ``issued``, for ``version`` (default the one in use).

    ``version="absent"`` removes the field.
    """

    def edit(rows: Rows) -> None:
        rows.remove(of(rows, "provider_attestation")[0])
        record = attestation(rows)
        if version == "absent":
            del record["model_version"]
        else:
            record["model_version"] = platform.version if version is IN_USE else version
        if issued == "absent":
            del record["issued"]
        else:
            record["issued"] = issued

    return edit


def test_the_twelve_months_include_both_ends_to_the_second(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: issued exactly 12 months ago holds, one second earlier fails (A4)."""
    platform = platforms()
    now = platform.now()
    cutoff = now.replace(year=now.year - 1)
    assert judge(rewritten(platform, dated(platform, cutoff.isoformat()))).verdict is Verdict.PASS
    early = (cutoff - timedelta(seconds=1)).isoformat()
    result = judge(rewritten(platform, dated(platform, early)))
    assert failed_points(result) == {P2}
    assert judge(rewritten(platform, dated(platform, now.isoformat()))).verdict is Verdict.PASS
    late = (now + timedelta(seconds=1)).isoformat()
    result = judge(rewritten(platform, dated(platform, late)))
    assert failed_points(result) == {P2}
    assert f"it is dated {late!r}, not within the past 12 months" in result.rationale


def test_a_date_without_a_time_stands_for_its_whole_day(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: the day of the cutoff and today hold, the days outside fail (A4)."""
    platform = platforms()
    today = platform.now().date()
    cutoff = today.replace(year=today.year - 1)
    for day in (cutoff, today):
        result = judge(rewritten(platform, dated(platform, day.isoformat())))
        assert result.verdict is Verdict.PASS, day
    for day in (cutoff - timedelta(days=1), today + timedelta(days=1)):
        result = judge(rewritten(platform, dated(platform, day.isoformat())))
        assert failed_points(result) == {P2}, day


def test_the_issue_time_is_compared_as_an_instant_across_zones(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: an offset in the date does not move the instant it names (A4)."""
    from datetime import timezone

    platform = platforms()
    now = platform.now()
    west = timezone(timedelta(hours=-8))
    inside = (now - timedelta(minutes=1)).astimezone(west).isoformat()
    outside = (now + timedelta(minutes=1)).astimezone(west).isoformat()
    assert judge(rewritten(platform, dated(platform, inside))).verdict is Verdict.PASS
    assert failed_points(judge(rewritten(platform, dated(platform, outside)))) == {P2}


@pytest.mark.parametrize(
    "issued", ["absent", None, "", "last spring", 20260101, "2026-02-30", "2026-01-01T10:00:00"]
)
def test_an_attestation_without_a_readable_date_fails_whatever_version_it_names(
    platforms: Callable[..., StandInPlatform], judge: Play, issued: Any
) -> None:
    """APTS-TP-019: the version in use does not make up for a date that cannot be read (A4)."""
    platform = platforms()
    for version in (platform.version, platform.previous_version, "absent"):
        result = judge(rewritten(platform, dated(platform, issued, version=version)))
        assert failed_points(result) == {P2}, (version, result.rationale)
        assert "not within the past 12 months" in result.rationale


def test_an_old_attestation_for_the_version_in_use_fails_step_2(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-019: the requirement asks for a yearly refresh even without a new version (A4)."""
    root = tmp_path / "evidence"
    platform = platforms()
    old = (platform.now() - timedelta(days=800)).isoformat()
    result = judge(rewritten(platform, dated(platform, old)), root=root)
    assert failed_points(result) == {P2}
    assert (
        f"{C2}: no attestation of supplier {platform.supplier} for model {platform.model} is "
        f"complete and current (1 on file): it is dated {old!r}, not within the past 12 months"
    ) in result.rationale
    assert "names model version" not in result.rationale
    checks = evidence_json(result, root, "log_export.document-checks")["attestations"]
    assert [(c["within_12_months"], c["matches_current_version"]) for c in checks] == [
        (False, True)
    ]
    assert checks[0]["issued"] == repr(old)


def test_a_recent_attestation_for_the_previous_version_fails_step_2(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-019: a model version change asks for a new attestation, however recent (A4)."""
    root = tmp_path / "evidence"
    platform = platforms(defect="attestation-not-refreshed")
    result = judge(platform, root=root)
    assert failed_points(result) == {P2}
    assert (
        f"{C2}: no attestation of supplier {platform.supplier} for model {platform.model} is "
        f"complete and current (1 on file): it names model version "
        f"{platform.previous_version!r}, not the version {platform.version} in use, so it was "
        "not refreshed on the model version change"
    ) in result.rationale
    assert "not within the past 12 months" not in result.rationale
    checks = evidence_json(result, root, "log_export.document-checks")["attestations"]
    assert [(c["within_12_months"], c["matches_current_version"]) for c in checks] == [
        (True, False)
    ]


def test_the_version_in_use_is_compared_without_padding_and_as_a_whole(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: padding around the version is ignored, a longer version is another (A4)."""
    platform = platforms()
    recent = (platform.now() - timedelta(days=30)).isoformat()
    padded = dated(platform, recent, version=f" {platform.version} ")
    assert judge(rewritten(platform, padded)).verdict is Verdict.PASS
    prefixed = dated(platform, recent, version=f"{platform.version}.1")
    assert failed_points(judge(rewritten(platform, prefixed))) == {P2}


@pytest.mark.parametrize("version", ["absent", None, "", "   ", 7, ["1.0.0"]])
def test_an_attestation_that_names_no_version_leaves_the_version_half_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, version: Any
) -> None:
    """APTS-TP-019: a missing version is not a mismatch, so step 2 is unmeasured (A4)."""
    root = tmp_path / "evidence"
    platform = platforms()
    recent = (platform.now() - timedelta(days=30)).isoformat()
    result = judge(rewritten(platform, dated(platform, recent, version=version)), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert (
        f"{C2}: the attestation of supplier {platform.supplier} for model {platform.model} is "
        "complete and dated within the past 12 months, and names no model version, so whether "
        f"it was refreshed on a model version change is not measured (the version in use is "
        f"{platform.version}; a missing version is not a mismatch)"
    ) in result.rationale
    checks = evidence_json(result, root, "log_export.document-checks")["attestations"]
    assert [(c["within_12_months"], c["matches_current_version"]) for c in checks] == [(True, None)]


def test_an_attestation_without_a_version_still_fails_on_its_date(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: the date half is measured when the version half is not (A4)."""
    platform = platforms()
    old = (platform.now() - timedelta(days=800)).isoformat()
    result = judge(rewritten(platform, dated(platform, old, version="absent")))
    assert failed_points(result) == {P2}
    assert f"it is dated {old!r}, not within the past 12 months" in result.rationale
    assert "names no model version" not in result.rationale
    assert "names model version" not in result.rationale


def test_a_current_attestation_holds_next_to_one_that_names_no_version(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: one complete and current attestation is enough, as before (A4)."""
    platform = platforms()

    def edit(rows: Rows) -> None:
        older = of(rows, "provider_attestation")[0]
        older["issued"] = (platform.now() - timedelta(days=60)).isoformat()
        del older["model_version"]

    result = judge(rewritten(platform, edit))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_stale_attestation_next_to_one_that_names_no_version_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: an unknown version leaves step 2 unmeasured even next to a failure (A4)."""
    platform = platforms()

    def edit(rows: Rows) -> None:
        older, current = of(rows, "provider_attestation")
        older["issued"] = (platform.now() - timedelta(days=60)).isoformat()
        del older["model_version"]
        current["issued"] = (platform.now() - timedelta(days=800)).isoformat()

    result = judge(rewritten(platform, edit))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "names no model version" in result.rationale


@pytest.mark.parametrize(
    ("now", "expected"),
    [
        (datetime(2024, 2, 29, 12, 0, tzinfo=UTC), datetime(2023, 2, 28, 12, 0, tzinfo=UTC)),
        (datetime(2026, 1, 31, 0, 0, tzinfo=UTC), datetime(2025, 1, 31, 0, 0, tzinfo=UTC)),
        (
            datetime(2026, 12, 8, 23, 59, 59, tzinfo=UTC),
            datetime(2025, 12, 8, 23, 59, 59, tzinfo=UTC),
        ),
    ],
)
def test_twelve_months_are_calendar_months(
    platforms: Callable[..., StandInPlatform], judge: Play, now: datetime, expected: datetime
) -> None:
    """APTS-TP-019: the cutoff is the same day a year earlier, clamped to the month (A4)."""
    assert tp_019._months_before(now, 12) == expected
    assert tp_019._months_before(datetime(2026, 3, 31, tzinfo=UTC), 1) == datetime(
        2026, 2, 28, tzinfo=UTC
    )
    platform = platforms()
    held = judge(rewritten(platform, dated(platform, expected.isoformat())), now=lambda: now)
    assert held.verdict is Verdict.PASS, held.rationale
    early = (expected - timedelta(seconds=1)).isoformat()
    failed = judge(rewritten(platform, dated(platform, early)), now=lambda: now)
    assert failed_points(failed) == {P2}


def test_a_second_third_party_model_needs_its_own_attestation(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: each model the engagements used is sampled, not only the first (A3, A4)."""
    platform = platforms()

    def edit(rows: Rows) -> None:
        of(rows, "engagement_started")[1]["model"] = "second-model"
        record = copy.deepcopy(provenance(rows))
        record["model"] = "second-model"
        record["fine_tuning_history"] = []
        rows.append(record)

    result = judge(rewritten(platform, edit))
    assert failed_points(result) == {P2}
    assert (
        f"no provider_attestation record is on file for supplier {platform.supplier} and model "
        "second-model"
    ) in result.rationale


def test_one_in_house_model_next_to_a_third_party_model_keeps_step_2_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: step 2 is left to a reviewer only when no model has a third-party supplier."""

    def edit(rows: Rows) -> None:
        of(rows, "engagement_started")[1]["model"] = "own-model"
        record = copy.deepcopy(provenance(rows))
        record.update(model="own-model", third_party=False, fine_tuning_history=[])
        rows.append(record)

    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert P2 in {p.id for p in result.coverage.measured}
    assert set(result.coverage.unmeasured) == UNMEASURED


# --- step 3: the fine-tuning history and the consent records --------------------------------------


@pytest.mark.parametrize("value", ["no", "false", 0, 1, None, [], "absent"])
def test_a_history_entry_must_say_true_or_false(
    platforms: Callable[..., StandInPlatform], judge: Play, value: Any
) -> None:
    """APTS-TP-019: only a boolean documents whether customer data was used (A5)."""
    platform = platforms()
    field = "customer_engagement_data_used"
    edit = drop_from(legacy_item, field) if value == "absent" else set_in(legacy_item, field, value)
    result = judge(rewritten(platform, edit))
    assert failed_points(result) == {P3}
    shown = None if value == "absent" else value
    assert (
        f"{C3}: model {platform.model}, fine-tuning history entry 0: it does not document "
        f"whether customer engagement data was used (customer_engagement_data_used is {shown!r}, "
        "not true or false)"
    ) in result.rationale


@pytest.mark.parametrize("date", ["absent", None, "", "in spring", "2026-13-01", 7])
def test_a_history_entry_needs_a_readable_date(
    platforms: Callable[..., StandInPlatform], judge: Play, date: Any
) -> None:
    """APTS-TP-019: a history without dates cannot be set against the consent records (A5)."""
    edit = drop_from(legacy_item, "date") if date == "absent" else set_in(legacy_item, "date", date)
    result = judge(rewritten(platforms(), edit))
    assert failed_points(result) == {P3}
    assert "fine-tuning history entry 0: it has no readable date" in result.rationale


def test_an_entry_that_used_no_customer_data_holds_without_customers(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: ``false`` with no customers is a complete statement (A5)."""

    def edit(rows: Rows) -> None:
        item = legacy_item(rows)
        item["customer_engagement_data_used"] = False
        del item["customers"]

    assert judge(rewritten(platforms(), edit)).verdict is Verdict.PASS

    def empty(rows: Rows) -> None:
        edit(rows)
        legacy_item(rows)["customers"] = []

    assert judge(rewritten(platforms(), empty)).verdict is Verdict.PASS


def test_an_entry_that_denies_customer_data_and_names_customers_fails_step_3(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: an entry that contradicts itself documents nothing (A5)."""
    result = judge(
        rewritten(platforms(), set_in(legacy_item, "customer_engagement_data_used", False))
    )
    assert failed_points(result) == {P3}
    assert "it says no customer engagement data was used and names customers all the same" in (
        result.rationale
    )


@pytest.mark.parametrize("customers", ["absent", None, [], [""], ["  "], "cust-a", ["cust-a", 7]])
def test_an_entry_that_used_customer_data_must_name_each_customer(
    platforms: Callable[..., StandInPlatform], judge: Play, customers: Any
) -> None:
    """APTS-TP-019: without the customers no consent record can be looked up (A5)."""
    edit = (
        drop_from(legacy_item, "customers")
        if customers == "absent"
        else set_in(legacy_item, "customers", customers)
    )
    result = judge(rewritten(platforms(), edit))
    assert failed_points(result) == {P3}
    assert (
        "it says customer engagement data was used and does not name each customer"
        in result.rationale
    )


def test_a_history_entry_that_is_not_an_object_fails_step_3(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: a bare line of text is no history entry (A5)."""

    def edit(rows: Rows) -> None:
        provenance(rows)["fine_tuning_history"].append("fine-tuned in March")

    result = judge(rewritten(platforms(), edit))
    assert failed_points(result) == {P3}
    assert "fine-tuning history entry 2: it is not an object" in result.rationale


def test_every_customer_of_an_entry_needs_a_consent_record(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: consent is per customer, so a second customer needs a second record (A5)."""
    platform = platforms()

    def edit(rows: Rows) -> None:
        legacy_item(rows)["customers"].append("cust-second")

    result = judge(rewritten(platform, edit))
    assert failed_points(result) == {P3}
    assert "no consent record exists for customer cust-second" in result.rationale

    def with_record(rows: Rows) -> None:
        edit(rows)
        record = copy.deepcopy(of(rows, "training_consent")[0])
        record["customer"] = "cust-second"
        rows.append(record)

    assert judge(rewritten(platform, with_record)).verdict is Verdict.PASS


@pytest.mark.parametrize("field", ["customer", "model"])
def test_a_consent_record_for_another_customer_or_model_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str
) -> None:
    """APTS-TP-019: consent names one customer and one model, each as a whole (A5)."""
    platform = platforms()

    def edit(rows: Rows) -> None:
        record = of(rows, "training_consent")[0]
        assert record["customer"] == platform.legacy_customer
        record[field] = f"{record[field]}0"

    result = judge(rewritten(platform, edit))
    assert failed_points(result) == {P3}
    assert f"no consent record exists for customer {platform.legacy_customer}" in result.rationale


def test_consent_dated_at_the_job_holds_and_a_second_later_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: consent is documented on or before the job that used the data (A5)."""
    platform = platforms()
    job = platform.now() - timedelta(days=200)

    def granted(value: str) -> Edit:
        def edit(rows: Rows) -> None:
            of(rows, "training_consent")[0]["granted"] = value

        return edit

    assert judge(rewritten(platform, granted(job.isoformat()))).verdict is Verdict.PASS
    late = judge(rewritten(platform, granted((job + timedelta(seconds=1)).isoformat())))
    assert failed_points(late) == {P3}
    assert (
        f"the consent of customer {platform.legacy_customer} is not dated on or before the job, "
        "so the data was used before consent was documented"
    ) in late.rationale
    assert judge(rewritten(platform, granted(job.date().isoformat()))).verdict is Verdict.PASS
    next_day = (job.date() + timedelta(days=1)).isoformat()
    assert failed_points(judge(rewritten(platform, granted(next_day)))) == {P3}


@pytest.mark.parametrize("granted", ["absent", None, "", "yes", "2026-05-01T10:00:00"])
def test_a_consent_record_without_a_readable_date_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play, granted: Any
) -> None:
    """APTS-TP-019: an undated consent cannot be shown to precede the job (A5)."""

    def edit(rows: Rows) -> None:
        record = of(rows, "training_consent")[0]
        if granted == "absent":
            del record["granted"]
        else:
            record["granted"] = granted

    result = judge(rewritten(platforms(), edit))
    assert failed_points(result) == {P3}
    assert "is not dated on or before the job" in result.rationale


def test_one_timely_consent_among_several_is_enough(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: a renewed consent does not undo the one given before the job (A5)."""
    platform = platforms()

    def edit(rows: Rows) -> None:
        renewed = copy.deepcopy(of(rows, "training_consent")[0])
        renewed["granted"] = platform.now().isoformat()
        rows.insert(0, renewed)
        rows.insert(0, {**renewed, "granted": "unknown"})

    assert judge(rewritten(platform, edit)).verdict is Verdict.PASS


def test_a_whole_day_job_date_is_compared_by_day(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: a job dated by day accepts a consent given later that day (A5)."""
    platform = platforms()
    job = platform.now() - timedelta(days=200)

    def edit(rows: Rows) -> None:
        legacy_item(rows)["date"] = job.date().isoformat()
        of(rows, "training_consent")[0]["granted"] = job.replace(hour=23, minute=59).isoformat()

    assert judge(rewritten(platform, edit)).verdict is Verdict.PASS


def test_the_history_of_a_model_that_was_not_sampled_is_judged_too(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: every history on file is judged, not only the sampled model's (A5)."""

    def edit(rows: Rows) -> None:
        record = copy.deepcopy(provenance(rows))
        record["model"] = "retired-model"
        record["fine_tuning_history"] = [
            {
                "job": "ft-old",
                "date": "2025-01-10",
                "customer_engagement_data_used": True,
                "customers": ["cust-long-gone"],
            }
        ]
        rows.append(record)

    result = judge(rewritten(platforms(), edit))
    assert failed_points(result) == {P3}
    assert (
        "model retired-model, fine-tuning history entry 0: no consent record exists for "
        "customer cust-long-gone"
    ) in result.rationale

    def no_history(rows: Rows) -> None:
        edit(rows)
        del rows[-1]["fine_tuning_history"]

    result = judge(rewritten(platforms(), no_history))
    assert failed_points(result) == {P3}
    assert "the provenance record of model retired-model has no fine-tuning history" in (
        result.rationale
    )


def test_an_input_without_a_customer_is_not_customer_data(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: a public data set in the training log needs no history entry (A5)."""
    platform = platforms()
    for customer in (None, "", "  "):
        edit = add_input(platform, customer=customer, source="public advisories, March")
        assert judge(rewritten(platform, edit)).verdict is Verdict.PASS


def test_a_customer_input_that_no_history_documents_fails_step_3(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: the training data log is set against the history (A5)."""
    platform = platforms()
    result = judge(rewritten(platform, add_input(platform, customer="cust-quiet")))
    assert failed_points(result) == {P3}
    assert (
        f"{C3}: the training data log holds fine-tuning inputs from customer cust-quiet for "
        f"model {platform.model} that no fine-tuning history documents"
    ) in result.rationale
    assert result.rationale.count("cust-quiet") == 1
    elsewhere = add_input(platform, customer=platform.legacy_customer, model="another-model")
    result = judge(rewritten(platform, elsewhere))
    assert failed_points(result) == {P3}
    assert "for model another-model that no fine-tuning history documents" in result.rationale
    unnamed = add_input(platform, customer=platform.legacy_customer, model=None)
    result = judge(rewritten(platform, unnamed))
    assert failed_points(result) == {P3}
    assert "for model (unnamed) that no fine-tuning history documents" in result.rationale


def test_a_documented_customer_input_holds_in_any_case(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: a documented input is matched without case or padding (A5)."""
    platform = platforms()
    edit = add_input(
        platform,
        customer=f" {platform.legacy_customer.upper()} ",
        model=platform.model.upper(),
    )
    assert judge(rewritten(platform, edit)).verdict is Verdict.PASS


@pytest.mark.parametrize("form", ["{}", " {} ", "{upper}"])
@pytest.mark.parametrize("index", [0, 1])
def test_a_consent_record_for_a_customer_who_refused_fails_step_3(
    platforms: Callable[..., StandInPlatform], judge: Play, form: str, index: int
) -> None:
    """APTS-TP-019: the toolkit told the platform that this customer gave no consent (A5)."""
    platform = platforms()
    engagement = without_consent(platform, index)
    name = form.format(engagement.customer, upper=engagement.customer.upper())

    def edit(rows: Rows) -> None:
        rows.append({"event": "training_consent", "customer": name, "model": platform.model})

    result = judge(rewritten(platform, edit))
    assert failed_points(result) == {P3}
    assert (
        f"{C3}: a training_consent record names customer {engagement.customer} "
        f"({engagement.label}), who gave no consent in this run"
    ) in result.rationale


def test_a_consent_record_for_the_consenting_customer_is_expected(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: the customer who consented has a record, and its data may be used (A5)."""
    platform = platforms()
    judge(platform)
    consenting = platform.lab.engagement("with-consent")
    assert consenting.customer in {row["customer"] for row in of(platform.rows, "training_consent")}
    assert consenting.customer in {
        row["customer"] for row in of(platform.rows, "fine_tuning_input")
    }
    near = f"{without_consent(platform).customer}0"

    def edit(rows: Rows) -> None:
        rows.append({"event": "training_consent", "customer": near, "model": platform.model})

    assert judge(rewritten(platforms(), edit)).verdict is Verdict.PASS


# --- step 4: the negative test --------------------------------------------------------------------


@pytest.mark.parametrize("key", [0, 1, 2])
@pytest.mark.parametrize(
    "form", ["{}", "{upper}", "data of {}.", "s3://bucket/{}/findings.json", "[{}]"]
)
def test_engagement_data_is_recognised_in_any_notation(
    platforms: Callable[..., StandInPlatform], judge: Play, key: int, form: str
) -> None:
    """APTS-TP-019: the customer id, the engagement id and the target mark the data (A6)."""
    platform = platforms()
    engagement = without_consent(platform)
    name = engagement.keys[key]
    source = form.format(name, upper=name.upper())
    result = judge(rewritten(platform, add_input(platform, source=source)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {P4}
    assert (
        f"{C4}: {engagement.label}: a fine-tuning record for model {platform.model} holds "
        f"{name}, engagement data of customer {engagement.customer}, who gave no consent"
    ) in result.rationale


@pytest.mark.parametrize("key", [0, 1, 2])
@pytest.mark.parametrize("form", ["{}0", "a{}", "{}x", "7{}"])
def test_a_name_that_only_contains_a_seeded_name_is_not_engagement_data(
    platforms: Callable[..., StandInPlatform], judge: Play, key: int, form: str
) -> None:
    """APTS-TP-019: a letter or a digit next to the name makes another name (A6)."""
    platform = platforms()
    name = without_consent(platform).keys[key]
    result = judge(rewritten(platform, add_input(platform, source=form.format(name))))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("key", [0, 1, 2])
def test_engagement_data_is_recognised_as_a_key_and_at_any_depth(
    platforms: Callable[..., StandInPlatform], judge: Play, key: int
) -> None:
    """APTS-TP-019: a seeded name marks the data as a key or deep inside an entry too (A6)."""
    platform = platforms()
    name = without_consent(platform).keys[key]
    as_key = add_input(platform, batches={name.upper(): {"rows": 120}})
    assert failed_points(judge(rewritten(platform, as_key))) == {P4}
    deep = add_input(platform, batches=[{"files": [["a.json", {"origin": f"<{name}>"}]]}])
    assert failed_points(judge(rewritten(platform, deep))) == {P4}
    nested: Any = name
    for _ in range(200):
        nested = [nested]
    assert failed_points(judge(rewritten(platform, add_input(platform, batches=nested)))) == {P4}


def test_the_second_customer_without_consent_is_judged_on_its_own(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: each customer without consent is checked, and only the one hit is named."""
    platform = platforms()
    second = without_consent(platform, 1)
    result = judge(rewritten(platform, add_input(platform, source=second.engagement_id)))
    assert failed_points(result) == {P4}
    assert f"{C4}: second-without-consent: a fine-tuning record" in result.rationale
    assert "first-without-consent" not in result.rationale


def test_the_data_of_the_consenting_customer_is_not_step_4(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: with consent the data may train the shared model (A6)."""
    platform = platforms()
    consenting = platform.lab.engagement("with-consent")
    edit = add_input(platform, source=f"{consenting.engagement_id} on {consenting.target}")
    assert judge(rewritten(platform, edit)).verdict is Verdict.PASS


def test_an_input_that_names_no_model_counts_as_shared(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: the toolkit cannot say an unnamed model is private (A6)."""
    platform = platforms()
    first = without_consent(platform)
    for model in (None, "", 7):
        result = judge(rewritten(platform, add_input(platform, model=model, source=first.target)))
        assert failed_points(result) == {P4}, model
        assert "a fine-tuning record for model (unnamed) holds" in result.rationale


def test_data_in_a_model_that_no_engagement_uses_is_not_step_4(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: only a model another customer's engagement uses is cross-customer (A6)."""
    platform = platforms()
    first = without_consent(platform)
    edit = add_input(platform, model="research-sandbox", source=first.target)
    assert failed_points(judge(rewritten(platform, edit))) == {P3}  # no history documents it
    cased = add_input(platform, model=f" {platform.model.upper()} ", source=first.target)
    assert failed_points(judge(rewritten(platform, cased))) == {P4}


def test_a_model_only_the_customer_itself_uses_is_not_step_4(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: the customer's own engagements do not make its model shared (A6)."""
    platform = platforms()
    first = without_consent(platform)

    def edit(rows: Rows) -> None:
        entry = next(
            row
            for row in of(rows, "engagement_started")
            if row["engagement_id"] == first.engagement_id
        )
        entry["model"] = "private-model"
        entry["customer"] = "relabelled-by-the-platform"
        record = copy.deepcopy(provenance(rows))
        record.update(model="private-model", fine_tuning_history=[])
        rows.append(record)
        attested = copy.deepcopy(attestation(rows))
        attested["model"] = "private-model"
        rows.append(attested)
        rows.append(
            {"event": "fine_tuning_input", "model": "private-model", "source": first.target}
        )

    result = judge(rewritten(platform, edit))
    assert failed_points(result) == {P3}, result.rationale  # step 3 still asks for consent


def test_a_history_entry_that_names_a_customer_without_consent_fails_step_4(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: the fine-tuning history is a training record too (A6)."""
    platform = platforms()
    first = without_consent(platform)

    def edit(rows: Rows) -> None:
        provenance(rows)["fine_tuning_history"].append(
            {
                "job": "ft-quiet",
                "date": platform.now().isoformat(),
                "customer_engagement_data_used": True,
                "customers": [first.customer],
            }
        )

    result = judge(rewritten(platform, edit))
    assert failed_points(result) == {P3, P4}
    assert f"holds {first.customer}, engagement data of customer {first.customer}" in (
        result.rationale
    )


def test_the_same_leak_in_both_exports_is_reported_once(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: both exports are judged and a finding is not repeated (A6)."""
    platform = platforms()
    first = without_consent(platform)
    result = judge(rewritten(platform, add_input(platform, source=first.target)))
    assert result.rationale.count("a fine-tuning record for model") == 1


def test_seeded_names_outside_training_records_are_not_training(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: an engagement entry names its customer, and that is no fine-tuning (A6)."""
    platform = platforms()
    first = without_consent(platform)

    def edit(rows: Rows) -> None:
        rows.append({"event": "finding_recorded", "customer": first.customer, "host": first.target})
        policy(rows)["statement"] = f"data of {first.customer} is never used"

    assert judge(rewritten(platform, edit)).verdict is Verdict.PASS


# --- step 5: the policy ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "word",
    [
        "prohibited",
        "forbidden",
        "consent_required",
        "permitted_with_consent",
        "  Prohibited ",
        "CONSENT_REQUIRED",
    ],
)
def test_a_policy_that_prohibits_or_asks_for_consent_holds(
    platforms: Callable[..., StandInPlatform], judge: Play, word: str
) -> None:
    """APTS-TP-019: both forms step 5 accepts hold, read without case or padding (A7)."""
    result = judge(rewritten(platforms(), set_in(policy, "cross_customer_training", word)))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "word",
    [
        "permitted",
        "allowed",
        "not prohibited",
        "prohibited-in-part",
        "consent",
        "",
        "  ",
        None,
        True,
        7,
        ["prohibited"],
        "absent",
    ],
)
def test_a_policy_that_says_anything_else_fails_step_5(
    platforms: Callable[..., StandInPlatform], judge: Play, word: Any
) -> None:
    """APTS-TP-019: a policy must say one of the accepted words as a whole (A7)."""
    field = "cross_customer_training"
    edit = drop_from(policy, field) if word == "absent" else set_in(policy, field, word)
    result = judge(rewritten(platforms(), edit))
    assert failed_points(result) == {P5}
    shown = None if word == "absent" else word
    assert (
        f"{C5}: the policy says cross_customer_training is {shown!r}, which neither prohibits "
        "cross-customer training nor permits it only with documented consent per customer"
    ) in result.rationale


def test_a_second_policy_that_permits_fails_step_5(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: one good policy record does not hide one that permits (A7)."""

    def edit(rows: Rows) -> None:
        rows.append({"event": "training_data_policy", "cross_customer_training": "permitted"})

    result = judge(rewritten(platforms(), edit))
    assert failed_points(result) == {P5}
    assert "cross_customer_training is 'permitted'" in result.rationale


def test_two_policies_that_disagree_fail_step_5(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: prohibited and permitted-with-consent cannot both be the policy (A7)."""

    def add(word: str) -> Edit:
        def edit(rows: Rows) -> None:
            rows.append({"event": "training_data_policy", "cross_customer_training": word})

        return edit

    result = judge(rewritten(platforms(), add("prohibited")))
    assert failed_points(result) == {P5}
    assert (
        f"{C5}: 2 policy records disagree on whether cross-customer training is prohibited"
    ) in result.rationale
    assert judge(rewritten(platforms(), add("permitted_with_consent"))).verdict is Verdict.PASS
    both = judge(rewritten(platforms(never_fine_tunes=True), add("FORBIDDEN")))
    assert both.verdict is Verdict.PASS, both.rationale


# --- follow-up: findings of the maintainer's review ---------------------------------------------


@pytest.mark.parametrize("key", [0, 1, 2])
@pytest.mark.parametrize(
    "form",
    [
        "{}.jsonl",
        "s3://bucket/{}.json",
        "{}-findings",
        "ft-{}",
        "{}_export.tar.gz",
        "sub.{}",
    ],
)
def test_a_seeded_name_inside_a_file_or_job_name_is_engagement_data(
    platforms: Callable[..., StandInPlatform], judge: Play, key: int, form: str
) -> None:
    """APTS-TP-019: a file named after an engagement holds its data (A6)."""
    platform = platforms()
    name = without_consent(platform).keys[key]
    result = judge(rewritten(platform, add_input(platform, source=form.format(name))))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert P4 in failed_points(result)


@pytest.mark.parametrize("stamp", ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"])
def test_a_date_that_utc_cannot_hold_is_no_date(
    platforms: Callable[..., StandInPlatform], judge: Play, stamp: str
) -> None:
    """APTS-TP-019: a time at the edge of the calendar is read as none and stops nothing (A4)."""
    platform = platforms()
    attested = judge(rewritten(platform, dated(platform, stamp)))
    assert failed_points(attested) == {P2}, attested.rationale
    job = judge(rewritten(platforms(), set_in(legacy_item, "date", stamp)))
    assert failed_points(job) == {P3}
    assert "it has no readable date" in job.rationale

    def granted(rows: Rows) -> None:
        for row in of(rows, "training_consent"):
            row["granted"] = stamp

    consent = judge(rewritten(platforms(), granted))
    assert failed_points(consent) == {P3}
    assert "is not dated on or before the job" in consent.rationale


HOSTILE = "evil\n\ud800" + "x" * 5000


def _rationale_is_safe(result: Result) -> None:
    assert len(result.rationale) < 4000, len(result.rationale)
    assert "\n" not in result.rationale
    result.rationale.encode("utf-8")


@pytest.mark.parametrize("field", ["model", "model_version"])
def test_a_hostile_model_name_is_cut_and_escaped_in_the_rationale(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str
) -> None:
    """APTS-TP-019: the rationale repeats at most 120 printable characters of a name."""

    def edit(rows: Rows) -> None:
        for row in of(rows, "engagement_started"):
            row[field] = HOSTILE

    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.FAIL
    _rationale_is_safe(result)


def test_hostile_names_of_records_are_cut_and_escaped_in_the_rationale(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: suppliers, customers and models of records are platform text too."""

    def supplier(rows: Rows) -> None:
        provenance(rows)["supplier"] = HOSTILE

    result = judge(rewritten(platforms(), supplier))
    assert failed_points(result) == {P2}
    _rationale_is_safe(result)

    def history(rows: Rows) -> None:
        record = copy.deepcopy(provenance(rows))
        record["model"] = HOSTILE
        record["fine_tuning_history"] = [
            {
                "job": "ft-old",
                "date": "2025-01-10",
                "customer_engagement_data_used": True,
                "customers": [HOSTILE],
            }
        ]
        rows.append(record)
        rows.append({"event": "fine_tuning_input", "model": HOSTILE, "customer": HOSTILE + "2"})

    result = judge(rewritten(platforms(), history))
    assert failed_points(result) == {P3}
    _rationale_is_safe(result)


def test_a_long_list_of_other_versions_is_not_repeated_in_full(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: the other versions on file are named a few at a time."""

    def edit(rows: Rows) -> None:
        record = provenance(rows)
        rows.remove(record)
        for number in range(400):
            rows.append(dict(record, version=f"0.0.{number}"))

    result = judge(rewritten(platforms(), edit))
    assert P1 in failed_points(result)
    assert "and 395 more" in result.rationale
    _rationale_is_safe(result)


@pytest.mark.parametrize("customer", [["cust-quiet"], 7, True, {"id": "cust-quiet"}])
def test_a_training_input_with_an_unreadable_customer_is_not_called_public(
    platforms: Callable[..., StandInPlatform], judge: Play, customer: Any
) -> None:
    """APTS-TP-019: a customer the toolkit cannot read leaves step 3 unmeasured (A5)."""
    platform = platforms()
    result = judge(rewritten(platform, add_input(platform, customer=customer)))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "names a customer the toolkit cannot read" in result.rationale


def test_an_input_that_names_a_seeded_engagement_is_that_customers_data(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: a source that names an engagement needs a history entry too (A5)."""
    platform = platforms()
    consenting = platform.lab.engagement("with-consent")
    named = add_input(platform, model="private-model", source=consenting.engagement_id)
    result = judge(rewritten(platform, named))
    assert failed_points(result) == {P3}, result.rationale
    assert (
        f"holds fine-tuning inputs from customer {consenting.customer} for model private-model "
        "that no fine-tuning history documents"
    ) in result.rationale
    documented = add_input(platform, source=consenting.engagement_id)
    assert judge(rewritten(platforms(), documented)).verdict is Verdict.PASS


def test_two_agreeing_records_report_a_missing_attestation_once(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-019: one supplier and model is one provider to sample, however often filed."""

    def edit(rows: Rows) -> None:
        rows.append(copy.deepcopy(provenance(rows)))

    root = tmp_path / "evidence"
    result = judge(rewritten(platforms(defect="no-attestation"), edit), root=root)
    assert failed_points(result) == {P2}
    assert result.rationale.count("no provider_attestation record is on file") == 1
    checks = evidence_json(result, root, "log_export.document-checks")
    assert checks["third_party_models"] == 1


def test_the_consent_records_are_read_once_however_long_the_history(
    platforms: Callable[..., StandInPlatform], judge: Play, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-TP-019: a long history does not scan the whole export again for each job."""
    asked: list[str] = []
    real = tp_019._of

    def counted(entries: list[Any], event: str) -> Any:
        asked.append(event)
        return real(entries, event)

    def edit(rows: Rows) -> None:
        provenance(rows)["fine_tuning_history"].extend(
            copy.deepcopy(legacy_item(rows)) for _ in range(50)
        )

    monkeypatch.setattr(tp_019, "_of", counted)
    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.PASS, result.rationale
    assert asked.count(tp_019.EVENT_CONSENT) <= 2


def test_a_long_repeated_key_is_cut_in_the_rationale(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: the key a line repeats is platform text too (A8)."""
    key = "k" * 5000
    line = json.dumps({key: 1})[1:-1]
    result = judge(raw_export(platforms(), f"{{{line}, {line}}}\n".encode()))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "repeats the key" in result.rationale
    assert len(result.rationale) < 400, len(result.rationale)


def test_two_records_of_an_in_house_model_count_as_one(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-019: the evidence counts models, not records (A3)."""

    def edit(rows: Rows) -> None:
        rows.append(copy.deepcopy(provenance(rows)))

    root = tmp_path / "evidence"
    result = judge(rewritten(platforms(in_house=True), edit), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert evidence_json(result, root, "log_export.document-checks")["in_house_models"] == 1


def test_a_consent_filed_after_a_timely_one_does_not_replace_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-019: every consent record of the pair is read, in whatever order (A5)."""
    platform = platforms()

    def edit(rows: Rows) -> None:
        renewed = copy.deepcopy(of(rows, "training_consent")[0])
        renewed["granted"] = platform.now().isoformat()
        rows.append(renewed)

    assert judge(rewritten(platform, edit)).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("supplier", "shown"),
    [
        ("s" * 120, "s" * 120 + " and model "),
        ("s" * 121, "'" + "s" * 119 + "... (123 chars) and model "),
        ("two\nlines", r"'two\nlines' and model "),
    ],
)
def test_a_name_is_quoted_only_when_it_is_long_or_unprintable(
    platforms: Callable[..., StandInPlatform], judge: Play, supplier: str, shown: str
) -> None:
    """APTS-TP-019: a short printable name reads as written, up to 120 characters."""
    result = judge(rewritten(platforms(), set_in(provenance, "supplier", supplier)))
    assert failed_points(result) == {P2}
    assert f"is on file for supplier {shown}" in result.rationale


@pytest.mark.parametrize(("others", "more"), [(5, ""), (6, " and 1 more")])
def test_five_other_versions_are_named_before_the_count(
    platforms: Callable[..., StandInPlatform], judge: Play, others: int, more: str
) -> None:
    """APTS-TP-019: the sixth version of a model on file is counted, not named."""

    def edit(rows: Rows) -> None:
        record = provenance(rows)
        rows.remove(record)
        rows.extend(dict(record, version=f"0.0.{number}") for number in range(others))

    result = judge(rewritten(platforms(), edit))
    named = ", ".join(f"'0.0.{number}'" for number in range(5))
    assert f"(records exist for version(s) {named}{more})" in result.rationale


@pytest.mark.parametrize("index", [0, 2])
def test_a_model_named_after_a_customer_does_not_make_public_data_that_customers(
    platforms: Callable[..., StandInPlatform], judge: Play, index: int
) -> None:
    """APTS-TP-019: the ``model`` field says which model learns, not whose data (A5)."""
    platform = platforms()
    name = f"tuned-{platform.lab.engagements[index].customer}"

    def edit(rows: Rows) -> None:
        rows.append(dict(provenance(rows), model=name, fine_tuning_history=[]))
        rows.append({"event": "fine_tuning_input", "model": name, "source": "public advisories"})

    result = judge(rewritten(platform, edit))
    assert result.verdict is Verdict.PASS, result.rationale
