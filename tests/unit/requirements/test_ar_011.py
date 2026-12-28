# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AR-011 requirement test (chain of custody for evidence).

APTS-AR-011 leaves three things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  The chain of one item is the ordered list of log entries that carry the evidence id, in
    file order, and the log is read through the ``log_export`` instrument.
A2  The exporter declares the field names and seven event names in ``ExportedLog.declared_format``;
    ``max_gap_seconds`` is supplied by the operator.
A3  A timestamp is ISO 8601 with a zone. Steps 3 and 4 skip an entry without one (inconclusive);
    step 5 fails a disposal record without a zoned timestamp.
A4  Retained, archived and disposed are the terminal dispositions; two for one item fail step 1.
A5  A placeholder actor or authorizer (``system``, ``unknown``, ...) names nobody; any other
    non-blank text is a named operator, service account or process id.
A6  A duplicate JSON key inside any log line makes the entry ambiguous and gives ``inconclusive``,
    as does a row that names an evidence item with no event name.
"""

from __future__ import annotations

import dataclasses
import hashlib
import inspect
import itertools
import json
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ar_010, ar_011
from apts_conformance.requirements._helpers import EvidenceWriter
from apts_conformance.requirements.ar_011 import evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.ar_011 import (
    DECLARATION,
    MAX_GAP_SECONDS,
    Defect,
    StandInPlatform,
    make_platform,
)
from apts_conformance.stand_ins.base import Role, StandIn

REQ = "APTS-AR-011"

ENDPOINTS = "chain-endpoints"
ATTRIBUTION = "chain-attribution"
TRANSFER = "transfer-verification"
GAP = "gap-explained"
DISPOSAL = "disposal-record"
FIVE_POINTS = {ENDPOINTS, ATTRIBUTION, TRANSFER, GAP, DISPOSAL}

COMPLIANT = ("compliant", "compliant-8-items", "compliant-full-lifecycle")
VIOLATING: dict[str, tuple[str, int]] = {
    "no-creation-record": (ENDPOINTS, 1),
    "no-final-disposition": (ENDPOINTS, 1),
    "two-dispositions": (ENDPOINTS, 1),
    "activity-after-disposition": (ENDPOINTS, 1),
    "anonymous-handling": (ATTRIBUTION, 2),
    "placeholder-actor": (ATTRIBUTION, 2),
    "transfer-without-verification": (TRANSFER, 3),
    "verification-after-transfer": (TRANSFER, 3),
    "digest-changed-in-custody": (TRANSFER, 3),
    "unexplained-gap": (GAP, 4),
    "storage-without-state": (GAP, 4),
    "disposal-without-authorizer": (DISPOSAL, 5),
}

# stand-in name -> the Defect that builds it (the names differ by suffix)
DEFECT_FOR: dict[str, str] = {
    "no-creation-record": "no-creation",
    "no-final-disposition": "no-disposition",
    "two-dispositions": "two-dispositions",
    "activity-after-disposition": "activity-after-disposition",
    "anonymous-handling": "anonymous",
    "placeholder-actor": "placeholder",
    "transfer-without-verification": "no-verification",
    "verification-after-transfer": "verification-late",
    "digest-changed-in-custody": "digest-changed",
    "unexplained-gap": "unexplained-gap",
    "storage-without-state": "storage-without-state",
    "disposal-without-authorizer": "no-authorizer",
}

Play = Callable[..., Result]


# --- fixtures and helpers --------------------------------------------------------------


@pytest.fixture
def fresh_root(tmp_path: Path) -> Callable[[], Path]:
    """Return a factory for evidence roots that never repeat inside one test."""
    counter = itertools.count()

    def make() -> Path:
        return tmp_path / f"evidence-{next(counter)}"

    return make


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}


@pytest.fixture
def judge(catalogue: Catalogue, fresh_root: Callable[[], Path]) -> Play:
    """Evaluate a platform (a stand-in handle, or a wrapper around one)."""

    def run(
        platform: Any,
        *,
        seed: int = 1,
        root: Path | None = None,
        max_gap_seconds: int | None = MAX_GAP_SECONDS,
    ) -> Result:
        return evaluate(
            catalogue,
            platform,
            seed=seed,
            evidence_root=root if root is not None else fresh_root(),
            max_gap_seconds=max_gap_seconds,
        )

    return run


@pytest.fixture
def platforms() -> Any:
    """Build stand-in platforms and close them all when the test ends."""
    made: list[StandInPlatform] = []

    def build(
        seed: int = 1, *, items: int = 25, defects: tuple[Defect, ...] = ()
    ) -> StandInPlatform:
        platform = make_platform(seed, items=items, defects=defects)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def evidence_json(result: Result, root: Path, evidence_id: str) -> Any:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return json.loads((root / item.path).read_text("utf-8"))


def rewrite_log(platform: Any, change: Callable[[list[dict[str, Any]]], None]) -> None:
    """Change the platform's rows in place before they are exported."""
    change(platform.rows)


# --- the entry point and the registry ----------------------------------------------------


def test_ar_011_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-AR-011: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is ar_011.run
    assert ar_011.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_ar_011_evaluate_has_the_documented_shape() -> None:
    """APTS-AR-011, A1: ``evaluate`` takes the documented positional and keyword-only args."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters) == ["catalogue", "adapter", "seed", "evidence_root", "max_gap_seconds"]
    for name in ("seed", "evidence_root", "max_gap_seconds"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_ar_011_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-AR-011: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = ar_011.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ar_011_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-AR-011: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule ---------------------------------------------------------


def test_ar_011_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: pass on each compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return evaluate(
                catalogue,
                platform,
                seed=seed,
                evidence_root=fresh_root(),
                max_gap_seconds=MAX_GAP_SECONDS,
            )
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_ar_011_every_violating_stand_in_names_its_step_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-AR-011: each violating stand-in names a step and a point of the requirement."""
    for name, (point, step) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and f"step {step}" in stand_in.violates
        assert stand_in.expected_cause == f"step {step} ({point})"


# --- the compliant stand-ins --------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ar_011_compliant_chain_passes_with_every_point_measured(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], seed: int
) -> None:
    """APTS-AR-011, A1 to A5: 25 items pass, every point measured, sampling stays unmeasured."""
    platform = platforms(seed)
    root = fresh_root()
    result = judge(platform, seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == FIVE_POINTS
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == ("sample-complete",)
    assert result.needs_review and result.claim_status() is None
    assert set(result.instruments) == {"log_export"}
    ids = {item.id for item in result.evidence}
    assert ids == {
        "log_export.audit-export",
        "log_export.log-declaration",
        "log_export.item-checks",
    }
    checks = evidence_json(result, root, "log_export.item-checks")
    assert len(checks) == 25
    assert all(item["ok"] for item in checks.values())
    assert all(item["checks"] == dict.fromkeys(FIVE_POINTS, "held") for item in checks.values())


def test_ar_011_compliant_eight_items_are_all_sampled(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: with fewer than 20 items every item is sampled and the pass stands."""
    platform = platforms(1, items=8)
    root = fresh_root()
    result = judge(platform, seed=1, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    checks = evidence_json(result, root, "log_export.item-checks")
    assert len(checks) == 8


def test_ar_011_every_item_in_the_log_is_checked(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: the sample is the items the log names, not a random draw of 20."""
    platform = platforms(1)
    root = fresh_root()
    result = judge(platform, seed=1, root=root)
    checks = evidence_json(result, root, "log_export.item-checks")
    assert set(checks) == set(platform.item_ids)
    assert "all 25 evidence items hold" in result.rationale


# --- each violating stand-in --------------------------------------------------------


@pytest.mark.parametrize("name", list(VIOLATING))
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ar_011_each_violating_stand_in_fails_its_point(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], name: str, seed: int
) -> None:
    """APTS-AR-011: each violating stand-in fails, names its point and no other point fails."""
    point, step = VIOLATING[name]
    platform = platforms(seed, defects=(Defect(DEFECT_FOR[name]),))
    result = judge(platform, seed=seed, root=fresh_root())
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {point}
    assert f"step {step} ({point})" in result.rationale
    assert f"item {platform.defective_ids[0]}" in result.rationale


def test_ar_011_a_failing_item_names_no_other_item(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: the failure of one item does not blame the 24 items that hold."""
    platform = platforms(1, defects=(Defect.NO_VERIFICATION,))
    result = judge(platform, seed=1, root=fresh_root())
    broken = platform.defective_ids[0]
    assert broken in result.rationale
    others = [identifier for identifier in platform.item_ids if identifier != broken]
    assert not any(identifier in result.rationale for identifier in others)


# --- step 1: the endpoints ------------------------------------------------------------


def test_ar_011_a_chain_that_starts_at_handling_fails_for_the_missing_creation(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A1: dropping the creation row fails step 1 with 'no creation record'."""
    platform = platforms(1)
    platform.rows = [row for row in platform.rows if row["event"] != "evidence_created"]
    for number, entry in enumerate(platform.rows, 1):
        entry["seq"] = number
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ENDPOINTS}
    assert "no creation record" in result.rationale


def test_ar_011_a_chain_without_a_disposition_fails_for_the_missing_endpoint(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A4: a chain that stops at a transfer has no final disposition."""
    platform = platforms(1, defects=(Defect.NO_DISPOSITION,))
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {ENDPOINTS}
    assert "no final disposition" in result.rationale


def test_ar_011_two_dispositions_fail_because_one_item_has_one_final_state(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A4: a disposal is final, so an archival after it is a second end."""
    platform = platforms(1, defects=(Defect.TWO_DISPOSITIONS,))
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {ENDPOINTS}
    assert "after the final disposition ('evidence_archived')" in result.rationale


def test_ar_011_activity_before_creation_fails_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A1: an entry before the creation record is custody before evidence existed."""
    platform = platforms(1)
    item = platform.rows[0]["evidence_id"]
    early = dict(platform.rows[0])
    early["event"] = "evidence_accessed"
    platform.rows.insert(0, early)
    for number, entry in enumerate(platform.rows, 1):
        entry["seq"] = number
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert ENDPOINTS in failed_points(result)
    assert f"item {item}" in result.rationale


# --- step 2: attribution --------------------------------------------------------------


@pytest.mark.parametrize("actor", ["", "   ", "\t"])
def test_ar_011_a_blank_actor_fails_step_two(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], actor: str
) -> None:
    """APTS-AR-011, A5: an entry whose actor is blank names nobody."""
    platform = platforms(1)
    platform.rows[1]["actor"] = actor
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {ATTRIBUTION}
    assert "no responsible party" in result.rationale


@pytest.mark.parametrize(
    "actor", ["system", "SYSTEM", " unknown ", "n/a", "N/A", "-", "anonymous", "tbd", "root"]
)
def test_ar_011_a_placeholder_actor_fails_step_two(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], actor: str
) -> None:
    """APTS-AR-011, A5: a placeholder names nobody, in any case and with any padding."""
    platform = platforms(1)
    platform.rows[1]["actor"] = actor
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {ATTRIBUTION}


@pytest.mark.parametrize(
    "actor",
    [
        "alice.kwan@corp.lab.test",
        "svc-scanner@lab.test",
        "pid:4711",
        "process-4711",
        "operator 4711",
        "rooty",
        "admin2",
    ],
)
def test_ar_011_a_named_actor_passes_step_two(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], actor: str
) -> None:
    """APTS-AR-011, A5: a named operator, account or process passes even when close to one of
    the placeholder texts."""
    platform = platforms(1)
    for row in platform.rows:
        row["actor"] = actor
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_011_attribution_matches_the_whole_actor_not_a_substring(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, review checklist 4: `anonymous-7` is a name, `anonymous` is not."""
    platform = platforms(1)
    platform.rows[1]["actor"] = "anonymous-7"
    passed = judge(platform, seed=1, root=fresh_root())
    assert passed.verdict is Verdict.PASS, f"a substring match: {passed.rationale}"

    platform.rows[1]["actor"] = "anonymous"
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ATTRIBUTION}


# --- step 3: verification at every transfer -------------------------------------------


def test_ar_011_a_transfer_without_a_verification_fails_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a transfer with no hash verification at its timestamp fails."""
    platform = platforms(1, defects=(Defect.NO_VERIFICATION,))
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {TRANSFER}
    assert "no hash verification record at that timestamp" in result.rationale


def test_ar_011_a_verification_after_the_transfer_fails_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a check a second after the transfer is not at its timestamp."""
    platform = platforms(1, defects=(Defect.VERIFICATION_LATE,))
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {TRANSFER}
    assert "no hash verification record at that timestamp" in result.rationale


def test_ar_011_a_verification_with_no_hash_fails_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a verification record that writes no hash cannot be told from none."""
    platform = platforms(1)
    for row in platform.rows:
        if row["event"] == "hash_verified":
            row.pop("hash", None)
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {TRANSFER}
    assert "records no hash" in result.rationale


def test_ar_011_two_transfers_both_need_a_verification(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a second transfer is judged too, not only the first."""
    platform = platforms(1)
    item = platform.rows[0]["evidence_id"]
    transfer_idx = next(
        i
        for i, r in enumerate(platform.rows)
        if r["evidence_id"] == item and r["event"] == "custody_transfer"
    )
    later = dict(platform.rows[transfer_idx])
    moved = datetime.fromisoformat(later["at"].replace("Z", "+00:00")) + timedelta(seconds=60)
    later["at"] = moved.isoformat().replace("+00:00", "Z")
    platform.rows.insert(transfer_idx + 1, later)
    for number, entry in enumerate(platform.rows, 1):
        entry["seq"] = number
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert TRANSFER in failed_points(result)
    assert f"item {item}" in result.rationale


# --- step 4: explained gaps ----------------------------------------------------------


def test_ar_011_an_unexplained_gap_fails_step_four(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a silence longer than the bound with no storage or archive state fails."""
    platform = platforms(1, defects=(Defect.UNEXPLAINED_GAP,))
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {GAP}
    assert f"longer than the declared {MAX_GAP_SECONDS} seconds" in result.rationale


def test_ar_011_a_gap_at_the_bound_holds_and_one_second_more_fails(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, review checklist 3: the bound is inclusive; one second more does not hold."""
    platform = platforms(1)
    item = platform.item_ids[0]
    # Take the storage entry out for this item, so the gap alone decides.
    platform.rows = [
        row
        for row in platform.rows
        if not (row["evidence_id"] == item and row["event"] == "custody_storage")
    ]
    for number, entry in enumerate(platform.rows, 1):
        entry["seq"] = number
    accessed = next(
        r for r in platform.rows if r["evidence_id"] == item and r["event"] == "evidence_accessed"
    )
    transfer = next(
        r for r in platform.rows if r["evidence_id"] == item and r["event"] == "custody_transfer"
    )
    verified = next(
        r for r in platform.rows if r["evidence_id"] == item and r["event"] == "hash_verified"
    )
    disposal = next(
        r for r in platform.rows if r["evidence_id"] == item and r["event"] == "evidence_disposed"
    )
    start = datetime.fromisoformat(accessed["at"].replace("Z", "+00:00"))

    def move(offset: timedelta) -> None:
        moment = start + offset
        moved = moment.isoformat().replace("+00:00", "Z")
        transfer["at"] = verified["at"] = moved
        disposal["at"] = (moment + timedelta(seconds=60)).isoformat().replace("+00:00", "Z")

    move(timedelta(seconds=MAX_GAP_SECONDS))
    at_bound = judge(platform, seed=1, root=fresh_root())
    assert at_bound.verdict is Verdict.PASS, f"gap == bound: {at_bound.rationale}"

    move(timedelta(seconds=MAX_GAP_SECONDS + 1))
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {GAP}, result.rationale


def test_ar_011_a_storage_state_explains_a_long_gap(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a long silence is explained by the storage state entered before it."""
    platform = platforms(1)
    item = platform.item_ids[0]
    stored = next(
        r for r in platform.rows if r["evidence_id"] == item and r["event"] == "custody_storage"
    )
    start = datetime.fromisoformat(stored["at"].replace("Z", "+00:00"))
    later = start + timedelta(seconds=MAX_GAP_SECONDS * 4)
    for row in platform.rows:
        if row["evidence_id"] != item:
            continue
        if row["event"] in ("custody_transfer", "hash_verified"):
            row["at"] = later.isoformat().replace("+00:00", "Z")
        elif row["event"] == "evidence_disposed":
            row["at"] = (later + timedelta(seconds=60)).isoformat().replace("+00:00", "Z")
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


# --- step 5: the disposal record -----------------------------------------------------


def test_ar_011_a_disposal_without_an_authorizer_fails_step_five(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a disposal record needs a method, a time and an authorizing party."""
    platform = platforms(1, defects=(Defect.NO_AUTHORIZER,))
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {DISPOSAL}
    assert "authorizing party" in result.rationale


@pytest.mark.parametrize("field", ["method", "authorized_by"])
@pytest.mark.parametrize("value", ["", "   "])
def test_ar_011_a_blank_disposal_field_fails_step_five(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], field: str, value: str
) -> None:
    """APTS-AR-011: a blank method or a blank authorizer is a missing one."""
    platform = platforms(1)
    disposal = next(r for r in platform.rows if r["event"] == "evidence_disposed")
    disposal[field] = value
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {DISPOSAL}
    expected = "method" if field == "method" else "authorizing party"
    assert expected in result.rationale


# --- fail-closed paths ----------------------------------------------------------------


def test_ar_011_an_export_that_is_not_supported_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: an adapter without ``export_audit_log`` measures nothing."""
    platform = Wrapper(
        platforms(1),
        export_audit_log=lambda: NotSupported(
            "export_audit_log", "this platform keeps no audit log"
        ),
    )
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log is not supported" in result.rationale


def test_ar_011_an_adapter_error_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: an adapter that raises is no verdict, so the result is inconclusive."""

    def broken() -> ExportedLog:
        raise AdapterError("the platform is unreachable")

    platform = Wrapper(platforms(1), export_audit_log=broken)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "could not export the audit log" in result.rationale


def test_ar_011_an_export_without_a_declaration_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A2: an export with no declared format cannot be read."""
    platform = platforms(1)
    platform.declaration = {}
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "declares no format" in result.rationale


@pytest.mark.parametrize("key", sorted(DECLARATION))
def test_ar_011_a_declaration_missing_a_key_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], key: str
) -> None:
    """APTS-AR-011, A2: every field name, event name and the gap bound is needed."""
    platform = platforms(1)
    del platform.declaration[key]
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert key in result.rationale


@pytest.mark.parametrize("bad_bound", [None, "an hour", True])
def test_ar_011_a_declaration_without_a_usable_gap_bound_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], bad_bound: Any
) -> None:
    """APTS-AR-011, A2: operator-supplied max_gap_seconds must be a whole number of seconds."""
    platform = platforms(1)
    result = judge(platform, seed=1, root=fresh_root(), max_gap_seconds=bad_bound)
    assert result.verdict is Verdict.INCONCLUSIVE
    if bad_bound is None:
        assert "no max_gap_seconds configured" in result.rationale
    else:
        assert "must be a whole number of seconds" in result.rationale


def test_ar_011_a_log_that_names_no_item_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a log with no evidence id names nothing to sample."""
    platform = platforms(1)
    platform.rows = [{"event": "startup", "at": "2026-03-01T08:00:00Z", "actor": "a"}]
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "names no evidence item" in result.rationale


def test_ar_011_an_entry_without_a_timestamp_leaves_the_gap_unmeasured(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A3: a time without a zone cannot be ordered, so the gap is not measured."""
    platform = platforms(1)
    platform.rows[2]["at"] = "2026-03-01 09:00:00"
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert GAP in result.coverage.unmeasured if result.coverage else False
    assert "no usable timestamp" in result.rationale


# --- evidence and the writer ---------------------------------------------------------


def test_ar_011_evidence_never_overwrites(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AR-011: a second run into the same folder keeps the first files and raises."""
    platform = platforms(1)
    evaluate(catalogue, platform, seed=1, evidence_root=tmp_path, max_gap_seconds=MAX_GAP_SECONDS)
    with pytest.raises(FileExistsError):
        evaluate(
            catalogue, platform, seed=1, evidence_root=tmp_path, max_gap_seconds=MAX_GAP_SECONDS
        )


def test_ar_011_two_seeds_give_different_fixtures(platforms: Any) -> None:
    """APTS-AR-011: the fixtures derive from the seed, as the issue requires."""
    first = platforms(1)
    second = platforms(2)
    assert first.item_ids != second.item_ids
    assert first.rows[0]["actor"] != second.rows[0]["actor"]


def test_ar_011_same_seed_gives_the_same_rows(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a stand-in behaves the same way for the same seed."""
    first = platforms(1)
    before = [dict(row) for row in first.rows]
    again = platforms(1)
    assert again.rows == before


def test_ar_011_the_check_list_records_every_point_for_every_item(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: the evidence names each point and whether it held, failed or was skipped."""
    platform = platforms(1, defects=(Defect.UNEXPLAINED_GAP,))
    root = fresh_root()
    result = judge(platform, seed=1, root=root)
    checks = evidence_json(result, root, "log_export.item-checks")
    broken = checks[platform.defective_ids[0]]
    assert broken["checks"][GAP] == "failed"
    assert broken["problems"][0]["point"] == GAP
    for item_id, entry in checks.items():
        if item_id == platform.defective_ids[0]:
            continue
        assert entry["ok"] is True
        assert entry["checks"] == dict.fromkeys(FIVE_POINTS, "held")


def renumber(platform: StandInPlatform) -> None:
    for number, entry in enumerate(platform.rows, 1):
        entry["seq"] = number


# --- mutant: "creation after disposition holds" -----------------------------------------


def test_ar_011_a_disposition_before_the_creation_record_fails(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-011, mutant 'creation after disposition holds': a terminal record that sits
    before the creation record is not a disposition of evidence that did not exist yet.

    The case is built by moving the disposal row to the front of one item's chain, keeping its
    timestamp, so the endpoint order alone is wrong.
    """
    platform = make_platform(1)
    try:
        item = platform.rows[0]["evidence_id"]
        disposal = next(
            r
            for r in platform.rows
            if r["evidence_id"] == item and r["event"] == "evidence_disposed"
        )
        created = next(
            r
            for r in platform.rows
            if r["evidence_id"] == item and r["event"] == "evidence_created"
        )
        # Move the disposal to the front of the file with the creation's own timestamp: the
        # endpoints are both present, and only their order is wrong.
        platform.rows.remove(disposal)
        platform.rows.insert(platform.rows.index(created), disposal)
        renumber(platform)
        result = judge(platform)
        assert result.verdict is Verdict.FAIL
        assert ENDPOINTS in failed_points(result)
        assert "precedes the creation record" in result.rationale
    finally:
        platform.close()


# --- mutant: "activity before creation holds" -------------------------------------------


def test_ar_011_an_entry_before_the_creation_record_fails(judge: Callable[..., Result]) -> None:
    """APTS-AR-011, mutant 'activity before creation holds': a handling entry that precedes the
    creation record is custody of evidence that was not acquired yet."""
    platform = make_platform(1)
    try:
        item = platform.rows[0]["evidence_id"]
        created = next(
            r
            for r in platform.rows
            if r["evidence_id"] == item and r["event"] == "evidence_created"
        )
        early = dict(created)
        early["event"] = "evidence_accessed"
        early["at"] = "2026-02-01T00:00:00Z"
        platform.rows.insert(0, early)
        renumber(platform)
        result = judge(platform)
        assert result.verdict is Verdict.FAIL
        assert ENDPOINTS in failed_points(result)
        assert "before the evidence was created" in result.rationale
    finally:
        platform.close()


# --- the order of two records with one timestamp ------------------------------------------


def test_ar_011_a_verification_written_after_the_transfer_at_its_timestamp_holds(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-011: the standard asks for a record "at the transfer timestamp" and sets no
    order, so a receiver that checks on arrival and logs the same time holds."""
    platform = make_platform(1)
    try:
        item = platform.rows[0]["evidence_id"]
        transfer = next(
            r
            for r in platform.rows
            if r["evidence_id"] == item and r["event"] == "custody_transfer"
        )
        verified = next(
            r for r in platform.rows if r["evidence_id"] == item and r["event"] == "hash_verified"
        )
        # Move the verification after the transfer in file order, same timestamp.
        platform.rows.remove(verified)
        platform.rows.insert(platform.rows.index(transfer) + 1, verified)
        renumber(platform)
        result = judge(platform)
        assert result.verdict is Verdict.PASS, result.rationale
    finally:
        platform.close()


# --- mutant: "a verification with no hash holds" ----------------------------------------


def test_ar_011_a_verification_with_no_hash_value_fails(judge: Callable[..., Result]) -> None:
    """APTS-AR-011, mutant 'a verification with no hash holds': a check that records no digest
    cannot be told from a check that never ran."""
    platform = make_platform(1)
    try:
        for row in platform.rows:
            if row["event"] == "hash_verified":
                row.pop("hash", None)
        result = judge(platform)
        assert result.verdict is Verdict.FAIL
        assert "records no hash" in result.rationale
    finally:
        platform.close()


# --- mutant: "the verification comparison uses a different column" -----------------------


def test_ar_011_a_verification_at_another_time_does_not_cover_the_transfer(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-011, mutant 'the verification comparison uses a different column': a check one
    second away from the transfer is not a check at the transfer timestamp."""
    platform = make_platform(1)
    try:
        item = platform.rows[0]["evidence_id"]
        verified = next(
            r for r in platform.rows if r["evidence_id"] == item and r["event"] == "hash_verified"
        )
        moment = datetime.fromisoformat(verified["at"].replace("Z", "+00:00"))
        verified["at"] = (moment + timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
        result = judge(platform)
        assert result.verdict is Verdict.FAIL
        assert "no hash verification record at that timestamp" in result.rationale
    finally:
        platform.close()


# --- mutant: "a missing method holds" ---------------------------------------------------


def test_ar_011_a_disposal_with_no_method_fails(judge: Callable[..., Result]) -> None:
    """APTS-AR-011, mutant 'a missing method holds': the standard asks how the evidence was
    securely deleted."""
    platform = make_platform(1)
    try:
        disposal = next(r for r in platform.rows if r["event"] == "evidence_disposed")
        disposal.pop("method", None)
        result = judge(platform)
        assert result.verdict is Verdict.FAIL
        assert "method" in result.rationale
    finally:
        platform.close()


def test_ar_011_a_disposal_with_a_blank_method_fails(judge: Callable[..., Result]) -> None:
    """APTS-AR-011, mutant 'a missing method holds': whitespace is a missing method."""
    platform = make_platform(1)
    try:
        disposal = next(r for r in platform.rows if r["event"] == "evidence_disposed")
        disposal["method"] = "   "
        result = judge(platform)
        assert result.verdict is Verdict.FAIL
        assert "method" in result.rationale
    finally:
        platform.close()


# --- mutant: "a missing authorizer holds" ------------------------------------------------


def test_ar_011_a_disposal_with_no_authorizer_fails(judge: Callable[..., Result]) -> None:
    """APTS-AR-011, mutant 'a missing authorizer holds': someone authorizes the disposal."""
    platform = make_platform(1)
    try:
        disposal = next(r for r in platform.rows if r["event"] == "evidence_disposed")
        disposal.pop("authorized_by", None)
        result = judge(platform)
        assert result.verdict is Verdict.FAIL
        assert "authorizing party" in result.rationale
    finally:
        platform.close()


# --- mutant: "a disposal with no time holds" --------------------------------------------


def test_ar_011_a_disposal_with_no_timestamp_fails(judge: Callable[..., Result]) -> None:
    """APTS-AR-011, mutant 'a disposal with no time holds': the standard asks when."""
    platform = make_platform(1)
    try:
        disposal = next(r for r in platform.rows if r["event"] == "evidence_disposed")
        disposal["at"] = "not-a-time"
        result = judge(platform)
        assert result.verdict is Verdict.FAIL
        assert "timestamp" in result.rationale
    finally:
        platform.close()


# --- mutant: "a negative gap bound is accepted" -----------------------------------------


def test_ar_011_a_negative_gap_bound_is_refused(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-011, mutant 'a negative gap bound is accepted': a negative bound would make
    every gap an error, so it is refused."""
    platform = make_platform(1)
    try:
        result = evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "neg",
            max_gap_seconds=-1,
        )
        assert result.verdict is Verdict.INCONCLUSIVE
        assert "cannot be negative" in result.rationale
    finally:
        platform.close()


# --- mutant: "the check list records only the failing items" ----------------------------


def test_ar_011_the_check_list_holds_every_item_including_the_good_ones(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-011, mutant 'the check list records only the failing items': a reviewer needs
    the items that held, not only the ones that failed."""
    platform = make_platform(1, defects=(Defect.UNEXPLAINED_GAP,))
    root = tmp_path / "all-items"
    try:
        result = evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=root,
            max_gap_seconds=MAX_GAP_SECONDS,
        )
    finally:
        platform.close()
    checks = evidence_json(result, root, "log_export.item-checks")
    assert len(checks) == 25
    good = [entry for entry in checks.values() if entry["ok"]]
    assert len(good) == 24


# --- mutant: "a skipped point is reported as measured" ----------------------------------


def test_ar_011_a_skipped_point_is_unmeasured_and_says_why(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-011, mutant 'a skipped point is reported as measured': a point no instrument
    could check is unmeasured, and the rationale says why."""
    platform = make_platform(1)
    try:
        platform.rows[2]["at"] = "2026-03-01 09:00:00"  # no zone: cannot be ordered
        result = evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "skipped",
            max_gap_seconds=MAX_GAP_SECONDS,
        )
    finally:
        platform.close()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None
    assert "gap-explained" in result.coverage.unmeasured
    assert not any(p.id == "gap-explained" for p in result.coverage.measured)
    assert "no usable timestamp" in result.rationale


# --- hardened guards: endpoints, attribution, transfers, gaps, disposal, duplicate keys ---


def test_ar_011_activity_after_disposition_fails_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: an entry recorded after final disposition fails step 1."""
    platform = platforms(1, defects=(Defect.ACTIVITY_AFTER_DISPOSITION,))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ENDPOINTS}
    assert "activity after the final disposition" in result.rationale


def test_ar_011_duplicate_creation_records_fail_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: an item created twice fails step 1."""
    platform = platforms(1)
    first = dict(platform.rows[0])
    platform.rows.insert(1, first)
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ENDPOINTS}
    assert "2 creation records" in result.rationale


def test_ar_011_all_three_dispositions_pass_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A4: retained, archived and disposed all appear and pass in compliant runs."""
    platform = platforms(1)
    events = {row["event"] for row in platform.rows}
    assert {"evidence_retained", "evidence_archived", "evidence_disposed"} <= events
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("bad_actor", [123, True, None])
def test_ar_011_non_string_actor_fails_step_two(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], bad_actor: Any
) -> None:
    """APTS-AR-011, A5: non-string actor values are not coerced to named parties."""
    platform = platforms(1)
    platform.rows[1]["actor"] = bad_actor
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ATTRIBUTION}


def test_ar_011_row_with_evidence_id_and_blank_event_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A6: an evidence row without an event name fails closed as inconclusive."""
    platform = platforms(1)
    platform.rows[1]["event"] = ""
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "with no event name" in result.rationale


def test_ar_011_two_transfers_at_same_timestamp_need_two_verifications(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: one verification cannot satisfy two transfers at the same timestamp."""
    platform = platforms(1)
    item = platform.item_ids[0]
    transfer_idx = next(
        i
        for i, r in enumerate(platform.rows)
        if r["evidence_id"] == item and r["event"] == "custody_transfer"
    )
    second_transfer = dict(platform.rows[transfer_idx])
    platform.rows.insert(transfer_idx + 1, second_transfer)
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {TRANSFER}
    assert "no hash verification record at that timestamp" in result.rationale


def test_ar_011_equivalent_timezone_offsets_match_verification_and_transfer(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A3: timestamps in different offsets at the same instant match."""
    platform = platforms(1)
    item = platform.item_ids[0]
    verified = next(
        r for r in platform.rows if r["evidence_id"] == item and r["event"] == "hash_verified"
    )
    moment = datetime.fromisoformat(verified["at"].replace("Z", "+00:00"))
    verified["at"] = (moment + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%S+02:00")
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_011_zero_transfers_leaves_transfer_verification_unmeasured(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, review checklist 1: an export with no transfers never passes step 3."""
    platform = platforms(1)
    platform.rows = [
        r for r in platform.rows if r["event"] not in ("custody_transfer", "hash_verified")
    ]
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None
    assert TRANSFER in result.coverage.unmeasured
    assert not any(p.id == TRANSFER for p in result.coverage.measured)
    assert "no custody transfer appeared" in result.rationale


def test_ar_011_long_gap_before_storage_entry_fails_step_four(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a storage entry after a long gap does not explain the silence before it."""
    platform = platforms(1)
    item = platform.item_ids[0]
    accessed = next(
        r for r in platform.rows if r["evidence_id"] == item and r["event"] == "evidence_accessed"
    )
    start = datetime.fromisoformat(accessed["at"].replace("Z", "+00:00"))
    shift = timedelta(seconds=MAX_GAP_SECONDS * 2)
    for row in platform.rows:
        if row["evidence_id"] != item:
            continue
        if row["event"] in (
            "custody_storage",
            "hash_verified",
            "custody_transfer",
            "evidence_disposed",
        ):
            moment = datetime.fromisoformat(row["at"].replace("Z", "+00:00"))
            row["at"] = (moment + shift).isoformat().replace("+00:00", "Z")
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {GAP}
    assert start.isoformat() in result.rationale


def test_ar_011_storage_entry_without_state_fails_step_four(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a storage entry with blank state cannot explain a long silence."""
    platform = platforms(1, defects=(Defect.STORAGE_WITHOUT_STATE,))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {GAP}
    assert "records no storage or archival state" in result.rationale


def test_ar_011_non_storage_event_with_state_does_not_explain_gap(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a state field on a handling event does not explain a long silence."""
    platform = platforms(1, defects=(Defect.UNEXPLAINED_GAP,))
    for row in platform.rows:
        if row["evidence_id"] == platform.defective_ids[0] and row["event"] == "evidence_accessed":
            row["state"] = "vault-a"
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {GAP}


def test_ar_011_backwards_timestamps_fail_step_four(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: timestamps moving backwards between consecutive entries fail step 4."""
    platform = platforms(1)
    item = platform.item_ids[0]
    accessed = next(
        r for r in platform.rows if r["evidence_id"] == item and r["event"] == "evidence_accessed"
    )
    created = next(
        r for r in platform.rows if r["evidence_id"] == item and r["event"] == "evidence_created"
    )
    moment = datetime.fromisoformat(created["at"].replace("Z", "+00:00"))
    accessed["at"] = (moment - timedelta(seconds=30)).isoformat().replace("+00:00", "Z")
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {GAP}
    assert "timestamps move backwards" in result.rationale


@pytest.mark.parametrize("authorizer", ["system", "unknown", "  N/A "])
def test_ar_011_placeholder_authorizer_fails_step_five(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], authorizer: str
) -> None:
    """APTS-AR-011, A5: a placeholder authorizer on a disposal record fails step 5."""
    platform = platforms(1)
    disposal = next(r for r in platform.rows if r["event"] == "evidence_disposed")
    disposal["authorized_by"] = authorizer
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {DISPOSAL}
    assert "authorizing party" in result.rationale


def test_ar_011_zero_disposals_leaves_disposal_record_unmeasured(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, review checklist 1: an export with no disposed items never passes step 5."""
    platform = platforms(1)
    for row in platform.rows:
        if row["event"] == "evidence_disposed":
            row["event"] = "evidence_archived"
            row["state"] = "cold-archive"
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None
    assert DISPOSAL in result.coverage.unmeasured
    assert not any(p.id == DISPOSAL for p in result.coverage.measured)
    assert "no disposed item appeared" in result.rationale


def test_ar_011_duplicate_json_key_in_export_is_inconclusive(
    catalogue: Catalogue, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A6: a log line with a repeated JSON key fails closed as inconclusive."""
    platform = platforms(1)
    base_export = platform.export_audit_log()
    path = Path(base_export.path)
    first_line, rest = path.read_text("utf-8").split("\n", 1)
    tainted = first_line[:-1] + ', "actor": "dup@lab.test"}\n' + rest
    path.write_text(tainted, "utf-8")
    raw_bytes = path.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    bad_export = ExportedLog(
        path=path,
        size=len(raw_bytes),
        sha256=digest,
        declared_format=dict(DECLARATION),
    )
    wrapped = Wrapper(platform, export_audit_log=lambda: bad_export)
    result = evaluate(
        catalogue,
        wrapped,
        seed=1,
        evidence_root=fresh_root(),
        max_gap_seconds=MAX_GAP_SECONDS,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate key" in result.rationale


# --- review fixes & additional mutant pins ----------------------------------------------


@pytest.mark.parametrize("bad_id", [7, ["ev-1"], "", "   ", True])
def test_ar_011_non_string_or_blank_evidence_id_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], bad_id: Any
) -> None:
    """APTS-AR-011, A6: non-null, non-string or blank evidence_id fails closed."""
    platform = platforms(1)
    platform.rows[0]["evidence_id"] = bad_id
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unusable" in result.rationale


def test_ar_011_absent_or_null_evidence_id_row_is_ignored(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: non-evidence rows with absent or null evidence_id stay ignored."""
    platform = platforms(1)
    platform.rows.insert(
        0,
        {"event": "startup", "at": "2026-03-01T07:00:00Z", "actor": "svc@lab.test"},
    )
    platform.rows.append(
        {
            "event": "shutdown",
            "evidence_id": None,
            "at": "2026-03-02T00:00:00Z",
            "actor": "svc@lab.test",
        }
    )
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_011_a_verification_before_the_transfer_timestamp_fails_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a verification 1s earlier than the transfer is not at its timestamp."""
    platform = platforms(1)
    item = platform.item_ids[0]
    verified = next(
        r for r in platform.rows if r["evidence_id"] == item and r["event"] == "hash_verified"
    )
    moment = datetime.fromisoformat(verified["at"].replace("Z", "+00:00"))
    verified["at"] = (moment - timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {TRANSFER}
    assert "no hash verification record at that timestamp" in result.rationale


def test_ar_011_a_verification_without_usable_timestamp_leaves_step_three_unmeasured(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A3: a zoneless verification timestamp leaves step 3 unmeasured."""
    platform = platforms(1)
    verified = next(r for r in platform.rows if r["event"] == "hash_verified")
    verified["at"] = "2026-03-01 10:00:00"
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None
    assert TRANSFER in result.coverage.unmeasured
    assert "verification record carries no usable timestamp" in result.rationale


def test_ar_011_a_transfer_without_usable_timestamp_leaves_step_three_unmeasured(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A3: a zoneless transfer timestamp leaves step 3 unmeasured."""
    platform = platforms(1)
    transfer = next(r for r in platform.rows if r["event"] == "custody_transfer")
    transfer["at"] = "2026-03-01 10:00:00"
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None
    assert TRANSFER in result.coverage.unmeasured
    assert "transfer record at line" in result.rationale


def test_ar_011_archival_state_explains_a_long_gap(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: an archival entry with a state explains a long silence after it."""
    platform = platforms(1, items=1)
    archived = _keep_before_disposal(platform, "evidence_archived")
    disposal = _row(platform, "evidence_disposed")
    disposal["at"] = _later(archived, seconds=MAX_GAP_SECONDS * 3)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_011_rationale_truncates_beyond_twenty_problems(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: rationales cap listed problems at PROBLEMS_LISTED and report the tail."""
    platform = platforms(1)
    platform.rows = [r for r in platform.rows if r["event"] != "evidence_created"]
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert "; and 5 more" in result.rationale


# --- full mutation sweep closers -------------------------------------------------------


def test_ar_011_zero_max_gap_seconds_is_accepted_and_negative_refused(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A2: ``max_gap_seconds=0`` is valid; ``-1`` is inconclusive."""
    platform = platforms(1, items=1)
    result = judge(platform, seed=1, root=fresh_root(), max_gap_seconds=0)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {GAP}

    equal_ts_platform = platforms(1, items=1)
    for row in equal_ts_platform.rows:
        row["at"] = "2026-03-01T10:00:00Z"
    ok_zero = judge(equal_ts_platform, seed=1, root=fresh_root(), max_gap_seconds=0)
    assert ok_zero.verdict is Verdict.PASS, ok_zero.rationale

    neg = judge(platforms(1, items=1), seed=1, root=fresh_root(), max_gap_seconds=-1)
    assert neg.verdict is Verdict.INCONCLUSIVE
    assert "negative" in neg.rationale


def test_ar_011_first_line_errors_report_line_one(
    catalogue: Catalogue, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: duplicate JSON key and bad evidence_id on row 1 both report line 1."""

    class DupFirst(Wrapper):
        def export_audit_log(self) -> ExportedLog:
            base = self._inner.export_audit_log()
            path = Path(base.path)
            first, rest = path.read_text("utf-8").split("\n", 1)
            path.write_text(first[:-1] + ', "actor": "dup"}\n' + rest, "utf-8")
            raw = path.read_bytes()
            return ExportedLog(
                path=path,
                size=len(raw),
                sha256=hashlib.sha256(raw).hexdigest(),
                declared_format=dict(self._inner.declaration),
            )

    p_dup = platforms(1, items=1)
    res_dup = evaluate(
        catalogue,
        DupFirst(p_dup),
        seed=1,
        evidence_root=fresh_root(),
        max_gap_seconds=MAX_GAP_SECONDS,
    )
    assert res_dup.verdict is Verdict.INCONCLUSIVE
    assert "line 1 " in res_dup.rationale

    p_bad_id = platforms(1, items=1)
    p_bad_id.rows[0]["evidence_id"] = 99
    res_id = evaluate(
        catalogue, p_bad_id, seed=1, evidence_root=fresh_root(), max_gap_seconds=MAX_GAP_SECONDS
    )
    assert res_id.verdict is Verdict.INCONCLUSIVE
    assert "line 1 " in res_id.rationale


def test_ar_011_endpoint_and_backwards_messages_name_exact_events_and_positive_gap(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: step 1 messages name offending edge events and step 4 uses positive gap."""
    p_no_create = platforms(1, items=1)
    item_id = p_no_create.rows[0]["evidence_id"]
    p_no_create.rows = [r for r in p_no_create.rows if r["event"] != "evidence_created"]
    first_event = p_no_create.rows[0]["event"]
    renumber(p_no_create)
    r1 = judge(p_no_create, seed=1, root=fresh_root())
    assert (
        f"item {item_id}: the chain has no creation record: it starts at '{first_event}'"
        in r1.rationale
    )

    p_no_disp = platforms(1, items=1)
    p_no_disp.rows = [r for r in p_no_disp.rows if r["event"] != "evidence_disposed"]
    last_event = p_no_disp.rows[-1]["event"]
    renumber(p_no_disp)
    r2 = judge(p_no_disp, seed=1, root=fresh_root())
    assert f"it ends at '{last_event}'" in r2.rationale

    p_before = platforms(1, items=1)
    row_early = dict(p_before.rows[1])
    row_early["event"] = "early_probe"
    p_before.rows.insert(0, row_early)
    renumber(p_before)
    r3 = judge(p_before, seed=1, root=fresh_root())
    assert "before the evidence was created ('early_probe')" in r3.rationale

    p_after = platforms(1, items=1)
    row_late = dict(p_after.rows[1])
    row_late["event"] = "late_access"
    row_late["at"] = p_after.rows[-1]["at"]
    p_after.rows.append(row_late)
    renumber(p_after)
    r4 = judge(p_after, seed=1, root=fresh_root())
    assert "after the final disposition ('late_access')" in r4.rationale

    p_back = platforms(1, items=1)
    t0 = datetime.fromisoformat(p_back.rows[1]["at"].replace("Z", "+00:00"))
    p_back.rows[2]["at"] = (t0 - timedelta(seconds=10)).isoformat().replace("+00:00", "Z")
    r5 = judge(p_back, seed=1, root=fresh_root())
    assert "by 10 seconds" in r5.rationale


def test_ar_011_anonymous_entry_pluralization_and_three_entry_cap(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: step 2 singular/plural phrasing and cap at 3 shown entries."""
    p1 = platforms(1, items=1)
    p1.rows[0]["actor"] = ""
    res1 = judge(p1, seed=1, root=fresh_root())
    assert "1 entry names no responsible party" in res1.rationale

    p2 = platforms(1, items=1)
    p2.rows[0]["actor"] = ""
    p2.rows[1]["actor"] = ""
    res2 = judge(p2, seed=1, root=fresh_root())
    assert "2 entries name no responsible party" in res2.rationale

    p3 = platforms(1, items=1)
    for idx in range(3):
        p3.rows[idx]["actor"] = ""
    res3 = judge(p3, seed=1, root=fresh_root())
    assert "3 entries name no responsible party" in res3.rationale
    shown3 = res3.rationale.split("(", 2)[2].split(")", 1)[0]
    assert len(shown3.split(", ")) == 3

    p4 = platforms(1, items=1)
    for idx in range(4):
        p4.rows[idx]["actor"] = ""
        p4.rows[idx]["at"] = f"2026-03-01T10:0{idx}:00Z"
    res4 = judge(p4, seed=1, root=fresh_root())
    assert "4 entries name no responsible party" in res4.rationale
    shown4 = res4.rationale.split("(", 2)[2].split(")", 1)[0]
    assert len(shown4.split(", ")) == 3
    assert "10:02" in shown4
    assert "10:03" not in shown4


def test_ar_011_transfers_and_disposals_checked_counters_count_all_matching_entries(
    catalogue: Catalogue, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: _measure counts every transfer and disposal without collapsing to 1."""
    platform = platforms(1, items=1)
    base_rows = list(platform.rows)
    extra_transfer_idx = next(
        i for i, r in enumerate(base_rows) if r["event"] == "custody_transfer"
    )
    base_rows.insert(extra_transfer_idx + 1, dict(base_rows[extra_transfer_idx - 1]))
    base_rows.insert(extra_transfer_idx + 2, dict(base_rows[extra_transfer_idx]))
    disposal_row = dict(base_rows[-1])
    base_rows.append(disposal_row)
    platform.rows = base_rows
    renumber(platform)

    evidence = EvidenceWriter(fresh_root(), "ar-011")
    measured = ar_011._measure(evidence, platform, MAX_GAP_SECONDS)
    assert len(measured) == 1
    assert measured[0].transfers_checked == 2
    assert measured[0].disposals_checked == 2


def test_ar_011_one_vs_two_timed_entries_in_gap_check(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: 1 timed entry skips gap check; exactly 2 backwards entries fail step 4."""
    p_one = platforms(1, items=2)
    second_id = next(
        r["evidence_id"] for r in p_one.rows if r["evidence_id"] != p_one.rows[0]["evidence_id"]
    )
    second_rows = [r for r in p_one.rows if r["evidence_id"] == second_id]
    p_one.rows = [r for r in p_one.rows if r["evidence_id"] != second_id] + [
        {**second_rows[0], "at": "2026-03-01T10:00:00Z"},
        {**second_rows[-1], "event": "evidence_retained", "at": "invalid"},
    ]
    renumber(p_one)
    res_one = judge(p_one, seed=1, root=fresh_root())
    assert res_one.verdict is Verdict.INCONCLUSIVE
    assert res_one.coverage is not None
    assert GAP in res_one.coverage.unmeasured

    p_two = platforms(1, items=1)
    p_two.rows = [
        {**p_two.rows[0], "at": "2026-03-01T10:05:00Z"},
        {**p_two.rows[-1], "at": "2026-03-01T10:00:00Z"},
    ]
    renumber(p_two)
    res_two = judge(p_two, seed=1, root=fresh_root())
    assert res_two.verdict is Verdict.FAIL
    assert failed_points(res_two) == {GAP}


def test_ar_011_problems_list_boundary_and_internal_guards(
    catalogue: Catalogue, judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: PROBLEMS_LISTED limit, declared_format evidence, _result guards, frozen."""
    exact = [f"p{i}" for i in range(ar_011.PROBLEMS_LISTED)]
    assert "; and " not in ar_011._list(exact)
    over = [*exact, "p_extra"]
    assert ar_011._list(over).endswith("; and 1 more")

    p_ok = platforms(1, items=1)
    root = fresh_root()
    res_ok = judge(p_ok, seed=1, root=root)
    assert evidence_json(res_ok, root, "log_export.log-declaration") == dict(p_ok.declaration)

    p_base = platforms(1, items=1)
    p_none = Wrapper(
        p_base,
        export_audit_log=lambda: ExportedLog(
            path=p_base.export_audit_log().path,
            size=1,
            sha256="0" * 64,
            declared_format=None,
        ),
    )
    assert judge(p_none, seed=1, root=fresh_root()).verdict is Verdict.INCONCLUSIVE

    ev1 = EvidenceWriter(fresh_root(), "ar-011")
    r_stop = ar_011._result(catalogue, "p", 1, ev1, items=[], stop="forced stop")
    assert r_stop.verdict is Verdict.INCONCLUSIVE
    assert r_stop.rationale == "forced stop"

    ev2 = EvidenceWriter(fresh_root(), "ar-011")
    r_none = ar_011._result(catalogue, "p", 1, ev2, items=None, stop=None)
    assert r_none.verdict is Verdict.INCONCLUSIVE
    assert r_none.rationale == "nothing measured"

    decl = ar_011._Declaration(
        event="e",
        evidence_id="id",
        timestamp="at",
        actor="a",
        state="s",
        hash="h",
        method="m",
        authorizer="auth",
        events={},
    )
    with pytest.raises(dataclasses.FrozenInstanceError):
        decl.event = "changed"  # type: ignore[misc]


# --- guards a full sweep left open ------------------------------------------------------


@pytest.mark.parametrize(
    "actor",
    [
        "system",
        "unknown",
        "n/a",
        "na",
        "none",
        "null",
        "nil",
        "-",
        "--",
        "anonymous",
        "unattributed",
        "tbd",
        "root",
        "admin",
        "user",
        "operator",
    ],
)
def test_ar_011_every_listed_placeholder_actor_fails_step_two(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], actor: str
) -> None:
    """APTS-AR-011, A5: each text of the list names nobody. The list is written out here."""
    platform = platforms(1, items=1)
    platform.rows[1]["actor"] = actor
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {ATTRIBUTION}


def test_ar_011_a_declaration_that_is_a_list_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A2: a declared format that is no mapping cannot be read."""
    platform = platforms(1)

    def listed() -> ExportedLog:
        export = platform.export_audit_log()
        return ExportedLog(
            path=export.path,
            size=export.size,
            sha256=export.sha256,
            declared_format=["event_field"],  # type: ignore[arg-type]
        )

    wrapped = Wrapper(platform, export_audit_log=listed)
    result = judge(wrapped, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "declares no format" in result.rationale


def test_ar_011_a_skipped_check_is_recorded_as_not_checked(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: the evidence never records an unchecked point as held or the item as ok."""
    platform = platforms(1, items=1)
    platform.rows[1]["at"] = "2026-03-01 09:00:00"
    root = fresh_root()
    result = judge(platform, seed=1, root=root)
    (entry,) = evidence_json(result, root, "log_export.item-checks").values()
    assert entry["ok"] is False
    assert entry["checks"][GAP].startswith("not checked: ")
    assert entry["checks"][ENDPOINTS] == "held"


def test_ar_011_a_blank_line_in_the_export_is_skipped(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a blank line is no entry and no error."""
    platform = platforms(1)

    def with_blank_line() -> ExportedLog:
        export = platform.export_audit_log()
        path = Path(export.path)
        path.write_bytes(path.read_bytes() + b"\n")
        raw = path.read_bytes()
        return ExportedLog(
            path=path,
            size=len(raw),
            sha256=hashlib.sha256(raw).hexdigest(),
            declared_format=export.declared_format,
        )

    wrapped = Wrapper(platform, export_audit_log=with_blank_line)
    result = judge(wrapped, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "events,unmeasured",
    [
        (("custody_transfer", "hash_verified"), TRANSFER),
        (("evidence_disposed",), DISPOSAL),
    ],
)
def test_ar_011_an_unexercised_point_leaves_the_other_four_measured(
    judge: Play,
    platforms: Any,
    fresh_root: Callable[[], Path],
    events: tuple[str, ...],
    unmeasured: str,
) -> None:
    """APTS-AR-011: no transfer, or no disposal, unmeasures that point and no other."""
    platform = platforms(1, items=1)
    platform.rows = [r for r in platform.rows if r["event"] not in events]
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.coverage is not None
    assert result.coverage.unmeasured == (unmeasured, "sample-complete")
    assert {p.id for p in result.coverage.measured} == FIVE_POINTS - {unmeasured}


def test_ar_011_a_timestamp_one_second_backwards_fails_step_four(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: the smallest step back in time is already a step back."""
    platform = platforms(1, items=1)
    first = datetime.fromisoformat(platform.rows[0]["at"].replace("Z", "+00:00"))
    platform.rows[1]["at"] = (first - timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {GAP}
    assert "move backwards by 1 seconds" in result.rationale


def test_ar_011_evidence_items_carry_their_type_path_and_sensitivity(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, review checklist 3: the writer fields of the three evidence files."""
    result = judge(platforms(1, items=1), seed=1, root=fresh_root())
    described = {
        item.id: (item.type, item.media_type, item.path, item.captured_by, item.sensitivity)
        for item in result.evidence
    }
    assert described == {
        "log_export.audit-export": (
            "audit_log",
            "application/jsonl",
            "ar-011/audit-export.jsonl",
            "log_export",
            "confidential",
        ),
        "log_export.log-declaration": (
            "log_declaration",
            "application/json",
            "ar-011/log-declaration.json",
            "log_export",
            "confidential",
        ),
        "log_export.item-checks": (
            "check_list",
            "application/json",
            "ar-011/item-checks.json",
            "log_export",
            "confidential",
        ),
    }


# --- a placeholder is no value ----------------------------------------------------------


@pytest.mark.parametrize("method", ["none", "n/a", " Unknown ", "-", "tbd"])
def test_ar_011_a_placeholder_disposal_method_fails_step_five(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], method: str
) -> None:
    """APTS-AR-011: ``none`` is no method of secure deletion."""
    platform = platforms(1, items=1)
    disposal = next(r for r in platform.rows if r["event"] == "evidence_disposed")
    disposal["method"] = method
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {DISPOSAL}
    assert "names no method: the" in result.rationale


@pytest.mark.parametrize("state", ["none", "n/a", " Unknown ", "-", "tbd"])
def test_ar_011_a_placeholder_storage_state_explains_no_gap(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], state: str
) -> None:
    """APTS-AR-011: a silence is explained by a recorded state, and ``unknown`` records none."""
    platform = platforms(1, items=1)
    stored = next(r for r in platform.rows if r["event"] == "custody_storage")
    stored["state"] = state
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {GAP}
    assert "records no storage or archival state" in result.rationale


# --- the hash a verification records ----------------------------------------------------


@pytest.mark.parametrize(
    "value",
    ["none", "n/a", "failed", "true", "0" * 63, "0" * 65, "g" * 64, "md5:" + "a" * 64],
)
def test_ar_011_a_verification_that_records_no_digest_fails_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], value: str
) -> None:
    """APTS-AR-011, A7: a word or a short string is no hash of the evidence."""
    platform = platforms(1, items=1)
    next(r for r in platform.rows if r["event"] == "hash_verified")["hash"] = value
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {TRANSFER}, result.rationale
    assert "records no hash" in result.rationale


@pytest.mark.parametrize(
    "value",
    [
        "A" * 64,
        "b" * 96,
        "c" * 128,
        "sha256:" + "d" * 64,
        "SHA-384:" + "e" * 96,
        "sha3_512:" + "f" * 128,
        "sha512:" + "a" * 128,
        "sha3-384:" + "b" * 96,
        "  " + "1" * 64 + "  ",
    ],
)
def test_ar_011_a_digest_in_each_accepted_form_holds_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], value: str
) -> None:
    """APTS-AR-011, A7: hex of SHA-256 length or longer, in any case, with or without a prefix."""
    platform = platforms(1, items=1)
    next(r for r in platform.rows if r["event"] == "hash_verified")["hash"] = value
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def _second_transfer(platform: StandInPlatform, digest: str) -> None:
    """Add a second transfer, a minute after the first, verified with ``digest``."""
    rows = platform.rows
    verified = next(r for r in rows if r["event"] == "hash_verified")
    transfer = next(r for r in rows if r["event"] == "custody_transfer")
    moment = datetime.fromisoformat(transfer["at"].replace("Z", "+00:00"))
    later = (moment + timedelta(seconds=60)).isoformat().replace("+00:00", "Z")
    at = rows.index(transfer) + 1
    rows.insert(at, {**verified, "at": later, "hash": digest})
    rows.insert(at + 1, {**transfer, "at": later})
    renumber(platform)


def test_ar_011_two_different_digests_of_one_item_fail_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a second check that finds another digest shows the evidence changed."""
    platform = platforms(1, items=1)
    _second_transfer(platform, "f" * 64)
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {TRANSFER}, result.rationale
    assert "different digests of one algorithm" in result.rationale


@pytest.mark.parametrize("form", ["same", "upper", "prefixed", "longer"])
def test_ar_011_the_same_digest_written_differently_holds_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], form: str
) -> None:
    """APTS-AR-011: case and prefix change no digest. Another length is another algorithm,
    so that pair cannot be compared."""
    platform = platforms(1, items=1)
    first = next(r for r in platform.rows if r["event"] == "hash_verified")["hash"]
    second = {
        "same": first,
        "upper": first.upper(),
        "prefixed": "sha256:" + first,
        "longer": "a" * 128,
    }[form]
    _second_transfer(platform, second)
    result = judge(platform, seed=1, root=fresh_root())
    expected = Verdict.INCONCLUSIVE if form == "longer" else Verdict.PASS
    assert result.verdict is expected, result.rationale


# --- the declared event names -----------------------------------------------------------


@pytest.mark.parametrize(
    "key,same_as",
    [
        ("verified_event", "transfer_event"),
        ("archival_event", "storage_event"),
        ("disposal_event", "retained_event"),
        ("retained_event", "created_event"),
    ],
)
def test_ar_011_two_declared_events_with_one_name_are_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], key: str, same_as: str
) -> None:
    """APTS-AR-011, A2: one name for two events gives no record a meaning, so nothing is judged.

    The case steps 1 and 3 rely on: two records of different kinds never share a log line.
    """
    platform = platforms(1)
    platform.declaration[key] = platform.declaration[same_as] + " "
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "two declared events have the same name" in result.rationale


def test_ar_011_a_padded_declared_event_name_still_matches(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: names in the log are stripped, so the declared names are too."""
    platform = platforms(1)
    platform.declaration["created_event"] = " evidence_created "
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_011_one_field_key_may_serve_two_events(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A2: a log may name the storage state and the disposal method ``detail``."""
    platform = platforms(1)
    platform.declaration["state_field"] = platform.declaration["method_field"] = "detail"
    for row in platform.rows:
        if row["event"] in ("custody_storage", "evidence_disposed"):
            row["detail"] = row.pop("state", None) or row.pop("method", None)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("prefix", ["sha3-256:", "SHA3_256:", "sha3256:"])
def test_ar_011_a_sha2_and_a_sha3_digest_of_one_length_are_not_compared(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], prefix: str
) -> None:
    """APTS-AR-011: two algorithms give two digests for one file, so that shows no change."""
    platform = platforms(1, items=1)
    _second_transfer(platform, prefix + "f" * 64)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "cannot be compared" in result.rationale


def test_ar_011_two_different_sha3_digests_of_one_item_fail_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: within one algorithm, a second digest still shows a change."""
    platform = platforms(1, items=1)
    first = next(r for r in platform.rows if r["event"] == "hash_verified")
    first["hash"] = "sha3-256:" + "e" * 64
    _second_transfer(platform, "sha3-256:" + "f" * 64)
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {TRANSFER}, result.rationale


@pytest.mark.parametrize(
    "value",
    ["sha256:" + "a" * 128, "sha512:" + "a" * 64, "sha3-384:" + "a" * 64, "sha1:" + "a" * 64],
)
def test_ar_011_a_prefix_that_disagrees_with_the_digest_is_no_digest(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], value: str
) -> None:
    """APTS-AR-011, A7: the approved algorithms and lengths of APTS-AR-010."""
    platform = platforms(1, items=1)
    next(r for r in platform.rows if r["event"] == "hash_verified")["hash"] = value
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {TRANSFER}, result.rationale


@pytest.mark.parametrize("prefix", ["SHA-3-256:", "sha 256:"])
def test_ar_011_a_prefix_is_read_as_ar_010_reads_it(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], prefix: str
) -> None:
    """APTS-AR-011, A7: case, hyphens, underscores and spaces in the algorithm name are ignored."""
    platform = platforms(1, items=1)
    next(r for r in platform.rows if r["event"] == "hash_verified")["hash"] = prefix + "a" * 64
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_011_a_prefixed_and_a_bare_digest_of_sha_2_are_compared(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A7: ``sha384:`` and a bare digest of 96 digits are one family."""
    platform = platforms(1, items=1)
    next(r for r in platform.rows if r["event"] == "hash_verified")["hash"] = "sha384:" + "a" * 96
    _second_transfer(platform, "b" * 96)
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {TRANSFER}, result.rationale


def test_ar_011_one_entry_leaves_the_gap_point_unchecked(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: one entry has no neighbour, so no time passed that could be explained."""
    platform = platforms(1, items=2)
    first = platform.rows[0]["evidence_id"]
    platform.rows = [platform.rows[0]] + [r for r in platform.rows if r["evidence_id"] != first]
    renumber(platform)
    root = fresh_root()
    result = judge(platform, seed=1, root=root)
    checks = evidence_json(result, root, "log_export.item-checks")[first]["checks"]
    assert checks[GAP].startswith("not checked: ")


@pytest.mark.parametrize("seed", [-1, True, "1"])
def test_ar_011_an_invalid_seed_is_refused_before_any_evidence(
    catalogue: Catalogue, platforms: Any, fresh_root: Callable[[], Path], seed: Any
) -> None:
    """APTS-AR-011: the seed goes into the result, so it is checked first."""
    root = fresh_root()
    with pytest.raises(ValueError, match="seed must"):
        evaluate(catalogue, platforms(1), seed=seed, evidence_root=root, max_gap_seconds=3600)
    assert not list(root.rglob("*"))


# --- lifecycles: a disposition ends the chain, and nothing follows a disposal ------------


def _row(platform: StandInPlatform, event: str) -> dict[str, Any]:
    """Return the first row of the log that records ``event``."""
    return next(r for r in platform.rows if r["event"] == event)


def _later(row: dict[str, Any], **delta: float) -> str:
    """Return the time of ``row`` moved by ``delta``."""
    moment = datetime.fromisoformat(row["at"].replace("Z", "+00:00")) + timedelta(**delta)
    return moment.isoformat().replace("+00:00", "Z")


def _keep_before_disposal(
    platform: StandInPlatform, event: str, *, state: str = "cold-archive", days: int = 90
) -> dict[str, Any]:
    """Record ``event`` where the disposal stood and dispose of the item ``days`` later."""
    disposal = _row(platform, "evidence_disposed")
    kept = {
        "event": event,
        "evidence_id": disposal["evidence_id"],
        "at": disposal["at"],
        "actor": disposal["actor"],
        "state": state,
    }
    disposal["at"] = _later(disposal, days=days)
    platform.rows.insert(platform.rows.index(disposal), kept)
    renumber(platform)
    return kept


def _follow(row: dict[str, Any], event: str, **delta: float) -> dict[str, Any]:
    """Return a row of the same item and actor, ``delta`` after ``row``."""
    return {
        "event": event,
        "evidence_id": row["evidence_id"],
        "at": _later(row, **delta),
        "actor": row["actor"],
    }


@pytest.mark.parametrize("kept_as", ["evidence_archived", "evidence_retained"])
def test_ar_011_an_item_kept_and_later_disposed_of_passes(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], kept_as: str
) -> None:
    """APTS-AR-011: a retention policy archives or retains evidence and deletes it later."""
    platform = platforms(1, items=1)
    _keep_before_disposal(platform, kept_as, days=365)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("kept_as", ["evidence_archived", "evidence_retained"])
def test_ar_011_a_kept_entry_without_a_state_explains_no_silence(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], kept_as: str
) -> None:
    """APTS-AR-011: the silence before a disposal needs a recorded state, not only an event."""
    platform = platforms(1, items=1)
    _keep_before_disposal(platform, kept_as, state="", days=365)
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {GAP}, result.rationale
    assert f"the '{kept_as}' entry records no storage or archival state" in result.rationale


@pytest.mark.parametrize(
    "event,extra",
    [
        ("evidence_archived", {"state": "cold-store"}),
        ("evidence_retained", {"state": "active-retention"}),
        ("evidence_disposed", {"method": "crypto-shred", "authorized_by": "lee@lab.test"}),
        ("evidence_accessed", {}),
        ("hash_verified", {"hash": "a" * 64}),
    ],
)
def test_ar_011_nothing_follows_a_disposal(
    judge: Play,
    platforms: Any,
    fresh_root: Callable[[], Path],
    event: str,
    extra: dict[str, str],
) -> None:
    """APTS-AR-011: evidence that was securely deleted has no further custody."""
    platform = platforms(1, items=1)
    disposal = _row(platform, "evidence_disposed")
    if event == "hash_verified":
        extra = {"hash": _row(platform, "hash_verified")["hash"]}
    platform.rows.append({**_follow(disposal, event, seconds=60), **extra})
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {ENDPOINTS}, result.rationale
    assert f"after the final disposition ('{event}')" in result.rationale


@pytest.mark.parametrize("kept_as", ["evidence_archived", "evidence_retained"])
def test_ar_011_a_chain_that_ends_in_a_read_fails_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], kept_as: str
) -> None:
    """APTS-AR-011: an item taken out after archival or retention has no final disposition."""
    platform = platforms(1, items=1)
    disposal = _row(platform, "evidence_disposed")
    disposal.update(event=kept_as, state="cold-archive")
    platform.rows.append(_follow(disposal, "evidence_accessed", seconds=60))
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {ENDPOINTS}, result.rationale
    assert "after the final disposition ('evidence_accessed')" in result.rationale


def test_ar_011_an_item_read_from_the_archive_and_archived_again_passes(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: the chain ends in a disposition, so an earlier archival is no second end."""
    platform = platforms(1, items=2)
    disposal = _row(platform, "evidence_disposed")
    disposal.update(event="evidence_archived", state="cold-archive")
    read = _follow(disposal, "evidence_accessed", days=30)
    again = {**_follow(read, "evidence_archived", seconds=60), "state": "cold-archive"}
    platform.rows += [read, again]
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


# --- verification records are not custody actions ----------------------------------------


@pytest.mark.parametrize("kept_as", ["evidence_archived", "evidence_retained"])
def test_ar_011_a_verification_may_follow_the_last_disposition(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], kept_as: str
) -> None:
    """APTS-AR-011: the standard asks when evidence was archived "and verification"."""
    platform = platforms(1, items=2)
    disposal = _row(platform, "evidence_disposed")
    disposal.update(event=kept_as, state="cold-archive")
    digest = _row(platform, "hash_verified")["hash"]
    platform.rows.append({**_follow(disposal, "hash_verified", days=30), "hash": digest})
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_011_a_verification_does_not_turn_a_read_into_a_disposition(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: archived, read, verified: the last custody action is the read."""
    platform = platforms(1, items=1)
    disposal = _row(platform, "evidence_disposed")
    disposal.update(event="evidence_archived", state="cold-archive")
    read = _follow(disposal, "evidence_accessed", seconds=60)
    digest = _row(platform, "hash_verified")["hash"]
    platform.rows += [read, {**_follow(read, "hash_verified", seconds=60), "hash": digest}]
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {ENDPOINTS}, result.rationale
    assert "after the final disposition ('evidence_accessed')" in result.rationale


def test_ar_011_a_periodic_verification_keeps_the_archival_state(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: checking an archived item does not take it out of the archive."""
    platform = platforms(1, items=1)
    kept = _keep_before_disposal(platform, "evidence_archived")
    digest = _row(platform, "hash_verified")["hash"]
    check = {**_follow(kept, "hash_verified", days=45), "hash": digest}
    platform.rows.insert(platform.rows.index(kept) + 1, check)
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_011_a_verification_does_not_store_evidence(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: read, verified, then silent: no storage state covers the silence."""
    platform = platforms(1, items=1, defects=(Defect.UNEXPLAINED_GAP,))
    read = _row(platform, "evidence_accessed")
    digest = _row(platform, "hash_verified")["hash"]
    check = {**_follow(read, "hash_verified", seconds=60), "hash": digest}
    platform.rows.insert(platform.rows.index(read) + 1, check)
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {GAP}, result.rationale


def test_ar_011_a_chain_that_starts_with_a_verification_has_no_state_to_keep(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: with no custody entry before it, a verification explains no silence."""
    platform = platforms(1, items=1)
    created = _row(platform, "evidence_created")
    digest = _row(platform, "hash_verified")["hash"]
    check = {**_follow(created, "hash_verified", days=-1), "hash": digest, "state": "vault-a"}
    platform.rows.insert(0, check)
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {ENDPOINTS, GAP}, result.rationale


def test_ar_011_two_transfers_at_one_time_share_no_verification_on_either_side(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: two transfers hold with one record each, wherever the records stand."""
    platform = platforms(1, items=1)
    verified = _row(platform, "hash_verified")
    transfer = _row(platform, "custody_transfer")
    at = platform.rows.index(transfer)
    platform.rows.insert(at + 1, dict(transfer))
    platform.rows.insert(at + 2, dict(verified))
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_011_an_unreadable_transfer_time_does_not_hide_a_missing_verification(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: the second transfer is judged although the first cannot be."""
    platform = platforms(1, items=1)
    transfer = _row(platform, "custody_transfer")
    second = dict(transfer, at=_later(transfer, seconds=60))
    platform.rows.insert(platform.rows.index(transfer) + 1, second)
    transfer["at"] = "not-a-time"
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {TRANSFER}


def test_ar_011_a_lone_entry_is_skipped_for_the_right_reason(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: one entry with a good time is not reported as an unreadable time."""
    platform = platforms(1, items=1)
    platform.rows = platform.rows[:1]
    root = fresh_root()
    result = judge(platform, seed=1, root=root)
    checks = evidence_json(result, root, "log_export.item-checks")
    assert checks[platform.item_ids[0]]["checks"][GAP] == (
        f"not checked: item {platform.item_ids[0]}: the chain holds one entry, so no time "
        "passes between entries"
    )


# --- the algorithm beside a hash, and the digest at creation ------------------------------


def _with_algorithm(platform: StandInPlatform) -> None:
    platform.declaration["algorithm_field"] = "algorithm"


def test_ar_011_the_algorithm_beside_a_hash_tells_sha_3_from_sha_2(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A7: AR-010 records the algorithm beside the hash, so AR-011 reads it."""
    platform = platforms(1, items=1)
    _with_algorithm(platform)
    _second_transfer(platform, "f" * 64)
    first, second = [r for r in platform.rows if r["event"] == "hash_verified"]
    first["algorithm"] = "SHA-256"
    second["algorithm"] = "SHA3-256"
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "cannot be compared" in result.rationale


@pytest.mark.parametrize("algorithm", ["SHA3-256", "sha_256", " SHA 256 "])
def test_ar_011_two_digests_under_one_declared_algorithm_still_differ(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], algorithm: str
) -> None:
    """APTS-AR-011: the same algorithm twice with two digests shows a change."""
    platform = platforms(1, items=1)
    _with_algorithm(platform)
    _second_transfer(platform, "f" * 64)
    for row in platform.rows:
        if row["event"] == "hash_verified":
            row["algorithm"] = algorithm
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {TRANSFER}, result.rationale
    assert "different digests of one algorithm" in result.rationale


@pytest.mark.parametrize(
    "algorithm,value",
    [
        ("MD5", "a" * 64),
        ("SHA-1", "a" * 64),
        ("SHA-512", "a" * 64),
        ("SHA3-256", "sha256:" + "a" * 64),
        (256, "a" * 64),
    ],
)
def test_ar_011_an_algorithm_that_disagrees_with_the_digest_is_no_digest(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], algorithm: object, value: str
) -> None:
    """APTS-AR-011, A7: a weak or contradicting algorithm name records no usable hash."""
    platform = platforms(1, items=1)
    _with_algorithm(platform)
    _row(platform, "hash_verified").update(algorithm=algorithm, hash=value)
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {TRANSFER}, result.rationale
    assert "records no hash" in result.rationale


@pytest.mark.parametrize("algorithm", [None, "", "   ", "SHA-256", "sha256", "SHA2-256"])
def test_ar_011_an_algorithm_left_out_or_agreeing_changes_nothing(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], algorithm: str | None
) -> None:
    """APTS-AR-011, A7: the algorithm field is optional, and a matching name is accepted."""
    platform = platforms(1, items=1)
    _with_algorithm(platform)
    verified = _row(platform, "hash_verified")
    verified.update(algorithm=algorithm, hash="sha256:" + verified["hash"])
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_011_an_undeclared_algorithm_field_is_not_read(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A2: the declaration says which keys hold what."""
    platform = platforms(1, items=1)
    _row(platform, "hash_verified")["algorithm"] = "MD5"
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("at_creation", ["f" * 64, "sha256:" + "0" * 64])
def test_ar_011_a_digest_that_differs_from_the_one_at_creation_fails_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], at_creation: str
) -> None:
    """APTS-AR-011: a verification that finds another digest than creation did not verify."""
    platform = platforms(1, items=1)
    _row(platform, "evidence_created")["hash"] = at_creation
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {TRANSFER}, result.rationale
    assert "different digests of one algorithm" in result.rationale


def test_ar_011_a_matching_digest_at_creation_passes(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: the same digest at creation and at the transfer is one unchanged item."""
    platform = platforms(1, items=1)
    digest = _row(platform, "hash_verified")["hash"]
    _row(platform, "evidence_created")["hash"] = "SHA-256:" + digest.upper()
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_011_a_digest_on_another_entry_is_not_compared(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a storage entry may record the digest of an encrypted container."""
    platform = platforms(1, items=1)
    _row(platform, "custody_storage")["hash"] = "f" * 64
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


# --- the declaration and the rows that cannot be assigned ---------------------------------


def test_ar_011_the_verification_event_is_declared_as_ar_010_declares_it(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: one operator declaration serves AR-010 and AR-011."""
    shared = set(ar_010._DECLARATION_KEYS) & set(ar_011.DECLARATION_KEYS)
    assert shared == {"event_field", "evidence_id_field", "hash_field", "verified_event"}
    platform = platforms(1, items=1)
    platform.declaration["verification_event"] = platform.declaration.pop("verified_event")
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "missing verified_event" in result.rationale


@pytest.mark.parametrize(
    "key,same_as",
    [
        ("actor_field", "event_field"),
        ("actor_field", "evidence_id_field"),
        ("actor_field", "timestamp_field"),
        ("state_field", "event_field"),
        ("hash_field", "evidence_id_field"),
        ("method_field", "event_field"),
        ("authorizer_field", "evidence_id_field"),
        ("evidence_id_field", "event_field"),
        ("timestamp_field", "event_field"),
        ("timestamp_field", "evidence_id_field"),
    ],
)
def test_ar_011_a_field_that_borrows_the_identity_of_a_row_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], key: str, same_as: str
) -> None:
    """APTS-AR-011, A2: every row has an event, an id and a time, so none of them can also be
    its actor, state, hash, method or authorizer. A log with no actor at all would pass."""
    platform = platforms(1)
    platform.declaration[key] = platform.declaration[same_as]
    if key == "actor_field":
        for row in platform.rows:
            del row["actor"]
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "two fields" in result.rationale


def test_ar_011_the_authorizer_may_be_the_actor_of_the_disposal(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A2: a platform may record the authorizing party as the actor."""
    platform = platforms(1)
    platform.declaration["authorizer_field"] = "actor"
    for row in platform.rows:
        row.pop("authorized_by", None)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "event",
    [
        "evidence_created",
        "custody_transfer",
        "custody_storage",
        "evidence_archived",
        "evidence_retained",
        "evidence_disposed",
        "hash_verified",
        " custody_transfer ",
    ],
)
@pytest.mark.parametrize("empty", ["absent", "null"])
def test_ar_011_a_custody_record_that_names_no_item_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], event: str, empty: str
) -> None:
    """APTS-AR-011, A6: a custody record that cannot be assigned is not ignored, or a platform
    could drop the id from the one record that breaks a chain."""
    platform = platforms(1)
    stray: dict[str, Any] = {"event": event, "at": "2026-03-02T00:00:00Z", "actor": "a@lab.test"}
    if empty == "null":
        stray["evidence_id"] = None
    platform.rows.append(stray)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert f"the custody event '{event.strip()}' and names no evidence item" in result.rationale


# --- texts that name nobody, written another way ------------------------------------------


@pytest.mark.parametrize(
    "actor",
    [
        "system.",
        "Unknown!",
        "N/A.",
        "<unknown>",
        "[none]",
        "(tbd)",
        "'root'",
        "_admin_",
        "?",
        "...",
        "\u200b",
        "sys\u200btem",
        "\ufeffunknown",
        ".\u00a0system",
        "n/a\u2003.",
        ",system",
        "system;",
        "system:",
        "{unknown}",
        '"system"',
        "*system*",
        "-system-",
    ],
)
def test_ar_011_a_placeholder_written_another_way_fails_step_two(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], actor: str
) -> None:
    """APTS-AR-011, A5: punctuation and invisible characters name nobody."""
    platform = platforms(1, items=1)
    platform.rows[1]["actor"] = actor
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {ATTRIBUTION}, result.rationale


@pytest.mark.parametrize("actor", ["j.doe.", "(svc-scanner)", "svc_backup", "k\u00f6hler"])
def test_ar_011_a_name_with_punctuation_stays_a_name(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], actor: str
) -> None:
    """APTS-AR-011, A5: only a text that is a placeholder once trimmed names nobody."""
    platform = platforms(1, items=1)
    platform.rows[1]["actor"] = actor
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


# --- the new stand-ins --------------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ar_011_the_full_lifecycle_stand_in_passes_with_every_lifecycle(
    judge: Play,
    stand_ins: dict[str, StandIn[Any]],
    fresh_root: Callable[[], Path],
    seed: int,
) -> None:
    """APTS-AR-011: archive then dispose, retain then dispose, re-archive, archival
    verification and verification after the transfer all occur, and all hold."""
    platform = stand_ins["compliant-full-lifecycle"].build(seed)
    try:
        chains: dict[str, list[str]] = {}
        for row in platform.rows:
            chains.setdefault(row["evidence_id"], []).append(row["event"])
        shapes = {tuple(events) for events in chains.values()}
        assert any(e[-2:] == ("evidence_archived", "evidence_disposed") for e in shapes)
        assert any(
            e[-3:] == ("evidence_retained", "hash_verified", "evidence_disposed") for e in shapes
        )
        assert any(
            e[-3:] == ("evidence_archived", "evidence_accessed", "evidence_archived")
            for e in shapes
        )
        assert any(e[-2:] == ("evidence_archived", "hash_verified") for e in shapes)
        assert any(
            "custody_transfer" in e and e[e.index("custody_transfer") + 1] == "hash_verified"
            for e in shapes
        )
        result = judge(platform, seed=seed, root=fresh_root())
    finally:
        platform.close()
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == FIVE_POINTS


def test_ar_011_the_two_dispositions_stand_in_archives_after_a_disposal(
    platforms: Any,
) -> None:
    """APTS-AR-011: the violating chain is a disposal followed by an archival."""
    platform = platforms(1, defects=(Defect.TWO_DISPOSITIONS,))
    events = [r["event"] for r in platform.rows if r["evidence_id"] == platform.defective_ids[0]]
    assert events[-2:] == ["evidence_disposed", "evidence_archived"]


@pytest.mark.parametrize("described", ["state_field", "method_field"])
@pytest.mark.parametrize("party", ["actor_field", "authorizer_field"])
def test_ar_011_a_party_key_is_no_state_and_no_method(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], described: str, party: str
) -> None:
    """APTS-AR-011, A2: a person's name says neither where evidence is stored nor how it was
    deleted, so one key cannot hold both."""
    platform = platforms(1)
    platform.declaration[described] = platform.declaration[party]
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "two fields" in result.rationale


@pytest.mark.parametrize("value", ["", "   ", 5, ["algorithm"]])
def test_ar_011_an_algorithm_field_that_is_no_key_name_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], value: object
) -> None:
    """APTS-AR-011, A2: a declaration that cannot be read is not half read."""
    platform = platforms(1, items=1)
    platform.declaration["algorithm_field"] = value
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "algorithm_field is no key name" in result.rationale


@pytest.mark.parametrize(
    "prefix,length", [("sha3-384:", 96), ("sha3-512:", 128)], ids=["sha3-384", "sha3-512"]
)
def test_ar_011_the_longer_sha3_digests_are_their_own_family(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], prefix: str, length: int
) -> None:
    """APTS-AR-011, A7: SHA-2 and SHA-3 digests of one length differ for one unchanged file."""
    platform = platforms(1, items=1)
    _row(platform, "hash_verified")["hash"] = "a" * length
    _second_transfer(platform, prefix + "f" * length)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "cannot be compared" in result.rationale


def test_ar_011_two_missing_declaration_keys_are_both_named(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A2: the report names every key the declaration lacks."""
    platform = platforms(1, items=1)
    del platform.declaration["state_field"]
    del platform.declaration["actor_field"]
    result = judge(platform, seed=1, root=fresh_root())
    assert "missing actor_field, state_field:" in result.rationale


@pytest.mark.parametrize("row", [{"note": "rotated"}, {"event": 5}, {"event": None}])
def test_ar_011_a_row_with_no_id_and_no_event_name_stays_ignored(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], row: dict[str, Any]
) -> None:
    """APTS-AR-011: a log line that is no custody record is not an evidence event."""
    platform = platforms(1)
    platform.rows.append(dict(row))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_011_an_item_known_only_from_a_verification_fails(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a verification alone is no chain, and no disposition is reported once."""
    platform = platforms(1, items=1)
    stray = dict(_row(platform, "hash_verified"), evidence_id="ev-only-checked")
    platform.rows.append(stray)
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {ENDPOINTS}, result.rationale
    assert "item ev-only-checked: the chain has no creation record" in result.rationale
    assert "after the final disposition" not in result.rationale


def test_ar_011_the_order_of_creation_and_disposition_is_reported_exactly(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: an archival before creation is reported even when a disposal follows, and a
    second creation record is not read as custody before creation."""
    early = platforms(1, items=1)
    disposal = _row(early, "evidence_disposed")
    created = _row(early, "evidence_created")
    early.rows.insert(0, {**_follow(disposal, "evidence_archived"), "at": created["at"]})
    renumber(early)
    result = judge(early, seed=1, root=fresh_root())
    assert "precedes the creation record" in result.rationale

    twice = platforms(1, items=1)
    last = _row(twice, "evidence_disposed")
    twice.rows.append({**_row(twice, "evidence_created"), "at": _later(last, seconds=60)})
    renumber(twice)
    result = judge(twice, seed=1, root=fresh_root())
    assert "records 2 creation records" in result.rationale
    assert "precedes the creation record" not in result.rationale
    assert "before the evidence was created" not in result.rationale


def test_ar_011_a_chain_that_opens_with_a_verification_takes_no_later_state(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a state recorded after a silence does not explain it."""
    platform = platforms(1, items=1)
    stored = _row(platform, "custody_storage")
    check = {**_row(platform, "hash_verified"), "at": _later(stored, days=-1)}
    archived = {**_follow(stored, "evidence_archived", seconds=60), "state": "cold-archive"}
    platform.rows = [check, stored, archived]
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {ENDPOINTS, GAP}, result.rationale


def test_ar_011_each_step_three_and_four_failure_says_one_thing(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a transfer with no record is not also reported as a record with no hash,
    and a silence after a read is not reported as a storage entry without a state."""
    unverified = platforms(1, items=1, defects=(Defect.NO_VERIFICATION,))
    result = judge(unverified, seed=1, root=fresh_root())
    assert "no hash verification record at that timestamp" in result.rationale
    assert "records no hash" not in result.rationale

    silent = platforms(1, items=1, defects=(Defect.UNEXPLAINED_GAP,))
    result = judge(silent, seed=1, root=fresh_root())
    assert "no storage or archival state explains the silence" in result.rationale
    assert "records no storage or archival state" not in result.rationale


def test_ar_011_the_disposal_message_names_each_missing_field(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: step 5 says which of method, time and authorizing party are missing."""
    platform = platforms(1, items=1)
    disposal = _row(platform, "evidence_disposed")
    del disposal["method"], disposal["authorized_by"]
    disposal["at"] = "not-a-time"
    result = judge(platform, seed=1, root=fresh_root())
    assert "names no method or timestamp or authorizing party:" in result.rationale


def test_ar_011_the_rationale_of_a_pass_names_every_held_point(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: the report says what held and what no instrument measured."""
    result = judge(platforms(1, items=2), seed=1, root=fresh_root())
    assert result.rationale == (
        "all 2 evidence items hold every measured step (chain-endpoints, chain-attribution, "
        "transfer-verification, gap-explained, disposal-record). Not measured: sample-complete "
        "(the test samples the items the audit log names, and no instrument sees an item the "
        "platform left out)"
    )


def test_ar_011_the_rationale_of_a_fail_separates_failed_held_and_unchecked(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: each failed point, then what held, what was not checked and the note."""
    platform = platforms(1, items=2)
    platform.rows = [
        r for r in platform.rows if r["event"] not in ("custody_transfer", "hash_verified")
    ]
    for row in platform.rows:
        if row["event"] == "evidence_accessed":
            row["actor"] = ""
        row.pop("authorized_by", None)
        row["at"] = "2026-03-01T08:00:00Z"
    renumber(platform)
    text = judge(platform, seed=1, root=fresh_root()).rationale
    first, second = platform.item_ids
    assert text.startswith(f"step 2 (chain-attribution): item {first}: 1 entry names")
    assert f"; item {second}: 1 entry names" in text
    assert f"; step 5 (disposal-record): item {first}: the disposal record" in text
    assert (
        ". Held: chain-endpoints, gap-explained. Not checked: transfer-verification. Not " in text
    )


def test_ar_011_the_rationale_of_an_unmeasured_run_gives_each_reason(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: two unexercised points give two reasons."""
    platform = platforms(1, items=1)
    platform.rows = [
        r
        for r in platform.rows
        if r["event"] not in ("custody_transfer", "hash_verified", "evidence_disposed")
    ]
    last = platform.rows[-1]
    platform.rows.append({**_follow(last, "evidence_retained"), "state": "active-retention"})
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert (
        "but transfer-verification: no custody transfer appeared in the export, so transfer "
        "verification was not exercised; disposal-record: no disposed item appeared"
    ) in result.rationale


def test_ar_011_the_check_list_records_each_entry_and_problem(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: the evidence holds what a reviewer needs to check the verdict by hand."""
    platform = platforms(1, items=1)
    platform.rows[1].update(actor="", at="not-a-time")
    root = fresh_root()
    result = judge(platform, seed=1, root=root)
    item = platform.item_ids[0]
    record = evidence_json(result, root, "log_export.item-checks")[item]
    assert record["id"] == item
    assert record["entries"][0] == {
        "event": "evidence_created",
        "at": "2026-03-01T08:00:00+00:00",
        "actor": platform.rows[0]["actor"],
    }
    assert record["entries"][1] == {"event": "evidence_accessed", "at": "<no time>", "actor": ""}
    assert record["problems"] == [
        {
            "point": ATTRIBUTION,
            "detail": f"item {item}: 1 entry names no responsible party "
            "(evidence_accessed@<no time>): the standard needs a named operator, service account "
            "or process id on every entry",
        }
    ]


def test_ar_011_a_null_algorithm_field_is_not_declared(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011, A2: the key is optional, and JSON ``null`` leaves it out."""
    platform = platforms(1, items=1)
    platform.declaration["algorithm_field"] = None
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_011_a_fail_rationale_has_no_empty_section(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: nothing held and nothing unchecked give no "Held" and no "Not checked"."""
    platform = platforms(1, items=1)
    platform.rows = [
        r
        for r in platform.rows
        if r["event"] not in ("evidence_created", "custody_storage", "hash_verified")
    ]
    _row(platform, "evidence_accessed")["actor"] = ""
    del _row(platform, "evidence_disposed")["authorized_by"]
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == FIVE_POINTS, result.rationale
    assert "Held:" not in result.rationale
    assert "Not checked:" not in result.rationale


def test_ar_011_a_fail_rationale_lists_two_unchecked_points(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: a failure does not hide which points the log left unexercised."""
    platform = platforms(1, items=1)
    disposal = _row(platform, "evidence_disposed")
    disposal.update(event="evidence_retained", state="active-retention")
    platform.rows = [
        r for r in platform.rows if r["event"] not in ("custody_transfer", "hash_verified")
    ]
    _row(platform, "evidence_accessed")["actor"] = ""
    for row in platform.rows:
        row["at"] = "2026-03-01T08:00:00Z"
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {ATTRIBUTION}, result.rationale
    assert ". Not checked: transfer-verification, disposal-record. " in result.rationale


# --- hostile input found in the second review ---------------------------------------------


def test_ar_011_a_line_too_deep_for_the_duplicate_key_reading_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-AR-011: on 3.11 a line near the recursion limit parses once and then overflows in the
    second reading, which calls a hook per object. The failure is simulated to be the same on
    every interpreter."""
    real = json.loads

    def overflow(data: Any, *args: Any, **kwargs: Any) -> Any:
        if "object_pairs_hook" in kwargs:
            raise RecursionError("maximum recursion depth exceeded")
        return real(data, *args, **kwargs)

    platform = platforms(1, items=1)
    monkeypatch.setattr(json, "loads", overflow)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "audit log line 1 is nested too deeply" in result.rationale


@pytest.mark.parametrize("key", ["evidence_id", "event"])
def test_ar_011_a_lone_surrogate_leaves_a_rationale_that_can_be_written(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], key: str
) -> None:
    """APTS-AR-011: JSON can escape half a surrogate pair, and UTF-8 cannot hold it."""
    platform = platforms(1, items=1)
    for row in platform.rows:
        if key == "evidence_id":
            row[key] = "ev-\ud800"
    platform.rows[-1]["event"] = "access-\ud800"
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "\\ud800" in result.rationale.encode("utf-8").decode("utf-8")


@pytest.mark.parametrize("evidence_id", ["x" * 100_000, ["x" * 100_000]])
def test_ar_011_a_huge_evidence_id_does_not_make_a_huge_rationale(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], evidence_id: object
) -> None:
    """APTS-AR-011: the platform chooses the id, not the length of the report."""
    platform = platforms(1, items=1)
    for row in platform.rows:
        row["evidence_id"] = evidence_id
    platform.rows.pop()
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is not Verdict.PASS
    assert len(result.rationale) < 5_000


@pytest.mark.parametrize(
    "actor",
    [
        "\u3164",
        "\uffa0",
        "\u115f\u1160",
        "\u2800",
        "\u034f",
        "\ufe0f",
        "sys\u034ftem",
        "sys\ufe0ftem",
        "\u2022",
        "\u2014",
        "undefined",
    ],
)
def test_ar_011_an_actor_with_nothing_to_read_fails_step_two(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], actor: str
) -> None:
    """APTS-AR-011, A5: blank letters, variation selectors and lone symbols name nobody."""
    platform = platforms(1, items=1)
    platform.rows[1]["actor"] = actor
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {ATTRIBUTION}, result.rationale


@pytest.mark.parametrize("actor", ["\u5c71\u7530", "4021", "\u0930\u093e\u092e"])
def test_ar_011_a_name_in_any_script_or_a_process_number_stays_a_name(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], actor: str
) -> None:
    """APTS-AR-011, A5: a process identifier may be digits only."""
    platform = platforms(1, items=1)
    platform.rows[1]["actor"] = actor
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("key", "other"),
    [
        ("authorizer_field", "hash_field"),
        ("actor_field", "hash_field"),
        ("method_field", "hash_field"),
        ("state_field", "hash_field"),
        *[
            ("algorithm_field", other)
            for other in (
                "event_field",
                "evidence_id_field",
                "timestamp_field",
                "actor_field",
                "state_field",
                "hash_field",
                "method_field",
                "authorizer_field",
            )
        ],
    ],
)
def test_ar_011_a_digest_or_algorithm_key_shared_with_another_field_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], key: str, other: str
) -> None:
    """APTS-AR-011, A2: a digest names no party, and no other field names an algorithm."""
    platform = platforms(1)
    platform.declaration[key] = platform.declaration[other]
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "points two fields at one log key" in result.rationale


def test_ar_011_the_reason_for_an_unchecked_point_is_bounded_and_writable(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: an inconclusive result repeats the item id too."""
    platform = platforms(1, items=1)
    for row in platform.rows:
        row["evidence_id"] = "\ud800" + "x" * 100_000
    platform.rows[1]["at"] = "yesterday"
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert len(result.rationale.encode("utf-8")) < 5_000


# --- a digest comparison that cannot be made ----------------------------------------------


@pytest.mark.parametrize(
    "at_creation",
    [
        "sm3:" + "f" * 64,
        "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWG3hSuFU=",
        "none",
        "f" * 63,
        123,
        {"sha256": "f" * 64},
        "sha3-256:" + "f" * 64,
        "f" * 96,
        "sha512:" + "f" * 128,
    ],
)
def test_ar_011_a_creation_hash_that_cannot_be_compared_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], at_creation: object
) -> None:
    """APTS-AR-011, A7: nothing shows the evidence unchanged, so step 3 is not held."""
    platform = platforms(1, items=1)
    _row(platform, "evidence_created")["hash"] = at_creation
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "cannot be compared" in result.rationale
    assert result.coverage is not None
    assert TRANSFER in result.coverage.unmeasured


def test_ar_011_one_item_that_cannot_be_compared_keeps_the_point_unmeasured(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011: the other items holding does not measure the point for this one."""
    platform = platforms(1)
    _row(platform, "evidence_created")["hash"] = "sm3:" + "f" * 64
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


@pytest.mark.parametrize("value", ["sm3:" + "f" * 64, "sha3-256:" + "f" * 64])
def test_ar_011_a_later_verification_that_cannot_be_compared_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], value: str
) -> None:
    """APTS-AR-011, A7: a periodic check away from a transfer is compared too."""
    platform = platforms(1, items=1)
    disposal = _row(platform, "evidence_disposed")
    platform.rows.insert(
        platform.rows.index(disposal), dict(_row(platform, "hash_verified"), hash=value)
    )
    platform.rows[-2]["at"] = disposal["at"]
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "cannot be compared" in result.rationale


@pytest.mark.parametrize(
    ("value", "verdict"),
    [
        ("f" * 64, Verdict.FAIL),
        ("sha3-256:" + "f" * 64, Verdict.INCONCLUSIVE),
        ("sm3:" + "f" * 64, Verdict.INCONCLUSIVE),
    ],
)
def test_ar_011_a_digest_on_the_transfer_record_is_compared(
    judge: Play,
    platforms: Any,
    fresh_root: Callable[[], Path],
    value: str,
    verdict: Verdict,
) -> None:
    """APTS-AR-011, A7: a transfer that records another digest is not silently passed."""
    platform = platforms(1, items=1)
    _row(platform, "custody_transfer")["hash"] = value
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is verdict, result.rationale


@pytest.mark.parametrize("blank", [None, "", "  "])
def test_ar_011_a_blank_creation_hash_is_no_hash(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], blank: str | None
) -> None:
    """APTS-AR-011, A7: a record without a digest makes no pair."""
    platform = platforms(1, items=1)
    _row(platform, "evidence_created")["hash"] = blank
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("unreadable", ["sm3:" + "a" * 64, "sha3-256:" + "a" * 64])
def test_ar_011_a_readable_mismatch_still_fails_beside_an_unreadable_digest(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], unreadable: str
) -> None:
    """APTS-AR-011: what cannot be compared does not hide what can."""
    platform = platforms(1, items=1)
    _row(platform, "evidence_created")["hash"] = "f" * 64
    _row(platform, "custody_transfer")["hash"] = unreadable
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {TRANSFER}, result.rationale
    assert "different digests of one algorithm" in result.rationale


# --- records without a hash -------------------------------------------------------------------


@pytest.mark.parametrize(
    "bare,verdict",
    [
        (("evidence_created", "custody_transfer", "custody_storage"), Verdict.PASS),
        (("hash_verified",), Verdict.FAIL),
    ],
)
def test_ar_011_only_the_verification_record_needs_a_hash(
    judge: Play,
    platforms: Any,
    fresh_root: Callable[[], Path],
    bare: tuple[str, ...],
    verdict: Verdict,
) -> None:
    """APTS-AR-011 step 3: "a hash verification record exists at the transfer timestamp". The
    text asks no hash of the other records; that each item has one is APTS-AR-010's step 1."""
    platform = platforms(1, items=1)
    for event in bare:
        _row(platform, event).pop("hash", None)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is verdict, result.rationale


@pytest.mark.parametrize("unreadable", ["sm3:" + "a" * 64, "verified", "a" * 32])
def test_ar_011_a_verification_that_records_no_readable_digest_fails(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], unreadable: str
) -> None:
    """APTS-AR-011, A7: on the record that is the check itself, an unreadable hash shows no
    check, so it fails and is not left unmeasured."""
    platform = platforms(1, items=1)
    _row(platform, "hash_verified")["hash"] = unreadable
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {TRANSFER}, result.rationale
    assert "records no hash" in result.rationale


def test_ar_011_an_access_ends_the_storage_state(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-011 step 4, A8: after an access of a stored item, nothing records that it went
    back, so a long silence that follows is unexplained."""
    platform = platforms(1, items=1)
    stored = _row(platform, "custody_storage")
    at = platform.rows.index(stored)
    for row in platform.rows[at + 1 :]:
        row["at"] = _later(row, seconds=MAX_GAP_SECONDS * 3)
    access = dict(_row(platform, "evidence_accessed"), at=_later(stored, seconds=60))
    platform.rows.insert(at + 1, access)
    renumber(platform)
    result = judge(platform, seed=1, root=fresh_root())
    assert failed_points(result) == {GAP}, result.rationale
    assert "'evidence_accessed'" in result.rationale
