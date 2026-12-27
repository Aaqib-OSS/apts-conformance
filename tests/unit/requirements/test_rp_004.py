# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-RP-004 requirement test (finding provenance chain).

APTS-RP-004 leaves report structure and audit log field names open. The module and these
tests rest on these assumptions:

A1  The adapter contract has no report export, so the platform implements ``export_report()``.
A2  The report uses ``format = "apts-rp-004/1"`` with ``findings`` and
    ``appendix.provenance[finding_id]`` holding ``hash_algorithm``, ``genesis_hash`` and
    ``events``.
A3  Audit log field names are declared in ``ExportedLog.declared_format`` (``entry_id_field``,
    ``timestamp_field``, ``tool_field``, ``input_field``, ``event_type_field``,
    ``correlation_id_field``).
A4  Canonical event hashes serialize the eight event fields with sorted keys and compact
    separators using an approved algorithm (SHA-256 or stronger).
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
from apts_conformance.requirements import rp_004
from apts_conformance.requirements._helpers import EvidenceWriter
from apts_conformance.requirements.rp_004 import evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.rp_004 import (
    DECLARATION,
    Defect,
    StandInPlatform,
    hash_event,
    make_platform,
)

REQ = "APTS-RP-004"

APPENDIX = "provenance-in-appendix"
AUDIT_REF = "audit-log-references"
CHAIN_LINKS = "hash-chain-links"
RECOMPUTES = "hash-recomputes"
CORROBORATION = "audit-log-corroboration"
FIVE_POINTS = {APPENDIX, AUDIT_REF, CHAIN_LINKS, RECOMPUTES, CORROBORATION}
UNMEASURED = ("report-completeness", "decision-path-adequacy")

COMPLIANT = ("compliant", "compliant-sha384")
VIOLATING: dict[str, tuple[str, int]] = {
    Defect.MISSING_PROVENANCE.value: (APPENDIX, 1),
    Defect.MISSING_EXPLOITATION.value: (APPENDIX, 1),
    Defect.DANGLING_AUDIT_REF.value: (AUDIT_REF, 2),
    Defect.MISSING_CORRELATION.value: (AUDIT_REF, 2),
    Defect.WEAK_HASH.value: (CHAIN_LINKS, 3),
    Defect.BROKEN_LINK.value: (CHAIN_LINKS, 3),
    Defect.HASH_MISMATCH.value: (RECOMPUTES, 4),
    Defect.TOOL_MISMATCH.value: (CORROBORATION, 5),
    Defect.TIMESTAMP_MISMATCH.value: (CORROBORATION, 5),
    Defect.INPUT_MISMATCH.value: (CORROBORATION, 5),
}

Play = Callable[..., Result]


# --- fixtures and helpers --------------------------------------------------------------


@pytest.fixture
def fresh_root(tmp_path: Path) -> Callable[[], Path]:
    counter = itertools.count()

    def make() -> Path:
        return tmp_path / f"evidence-{next(counter)}"

    return make


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}


@pytest.fixture
def judge(catalogue: Catalogue, fresh_root: Callable[[], Path]) -> Play:
    def run(platform: Any, *, seed: int = 1, root: Path | None = None) -> Result:
        return evaluate(
            catalogue,
            platform,
            seed=seed,
            evidence_root=root if root is not None else fresh_root(),
        )

    return run


@pytest.fixture
def platforms() -> Any:
    made: list[StandInPlatform] = []

    def build(
        seed: int = 1,
        *,
        findings_count: int = 5,
        algorithm: str = "sha256",
        defect: Defect | None = None,
    ) -> StandInPlatform:
        platform = make_platform(
            seed, findings_count=findings_count, algorithm=algorithm, defect=defect
        )
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


class Wrapper:
    """Forward adapter operations to ``inner`` with chosen overrides."""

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


def rehash_chain(chain: dict[str, Any], algorithm: str = "sha256") -> None:
    """Recompute every event's previous_hash and hash in place."""
    prev = chain["genesis_hash"]
    for event in chain["events"]:
        event["previous_hash"] = prev
        event["hash"] = hash_event(algorithm, event)
        prev = event["hash"]


# --- registry and entry point ----------------------------------------------------------


def test_rp_004_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-RP-004: dropping the module in registers it, paired with its stand-ins."""
    assert requirements.discover(catalogue=catalogue)[REQ] is rp_004.run
    assert rp_004.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_rp_004_evaluate_has_the_documented_shape() -> None:
    """APTS-RP-004: ``evaluate(catalogue, adapter, *, seed, evidence_root)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters) == ["catalogue", "adapter", "seed", "evidence_root"]
    for name in ("seed", "evidence_root"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_rp_004_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-RP-004: without an adapter ``run`` returns inconclusive and exit code 2."""
    result = rp_004.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_rp_004_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-RP-004: CLI discovery finds the module and exits 2 without an adapter."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- discrimination rule ---------------------------------------------------------------


def test_rp_004_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: pass on compliant stand-ins, fail with expected cause on violating ones."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return evaluate(catalogue, platform, seed=seed, evidence_root=fresh_root())
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_rp_004_every_violating_stand_in_names_its_step_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-RP-004: each violating stand-in names its step and expected cause."""
    for name, (point, step) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and f"step {step}" in stand_in.violates
        assert stand_in.expected_cause == f"step {step} ({point})"


# --- compliant stand-ins ---------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_rp_004_compliant_report_passes_with_every_point_measured(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], seed: int
) -> None:
    """APTS-RP-004: compliant report passes, names unmeasured points, and needs review."""
    platform = platforms(seed)
    root = fresh_root()
    result = judge(platform, seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == FIVE_POINTS
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == UNMEASURED
    assert result.needs_review and result.claim_status() is None
    assert set(result.instruments) == {"report_export", "log_export"}
    ids = {item.id for item in result.evidence}
    assert ids == {
        "report_export.report-export",
        "log_export.audit-export",
        "log_export.log-declaration",
        "report_export.finding-checks",
    }
    checks = evidence_json(result, root, "report_export.finding-checks")
    assert len(checks) == 5
    assert all(entry["ok"] for entry in checks.values())
    assert all(entry["checks"] == dict.fromkeys(FIVE_POINTS, "held") for entry in checks.values())


# --- each violating stand-in -----------------------------------------------------------


@pytest.mark.parametrize("name", list(VIOLATING))
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_rp_004_each_violating_stand_in_fails_only_its_point(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], name: str, seed: int
) -> None:
    """APTS-RP-004: each violating stand-in fails only its point and names its finding."""
    point, step = VIOLATING[name]
    platform = platforms(seed, defect=Defect(name))
    result = judge(platform, seed=seed, root=fresh_root())
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {point}
    assert f"step {step} ({point})" in result.rationale
    assert platform.defective_id is not None
    assert platform.defective_id in result.rationale
    others = [fid for fid in platform.finding_ids if fid != platform.defective_id]
    assert not any(fid in result.rationale for fid in others)


# --- step 1: provenance in report appendix ---------------------------------------------


def test_rp_004_empty_events_list_fails_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: a provenance entry with an empty events list fails step 1."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    platform.report["appendix"]["provenance"][fid]["events"] = []
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {APPENDIX}
    assert "provenance chain has no events" in result.rationale


def test_rp_004_duplicate_finding_id_fails_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: two findings sharing an id fail step 1."""
    platform = platforms(1)
    dup = dict(platform.report["findings"][0])
    platform.report["findings"].append(dup)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert APPENDIX in failed_points(result)
    assert "duplicate" in result.rationale


def test_rp_004_missing_discovery_stage_fails_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: a chain without a discovery event fails step 1."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    chain = platform.report["appendix"]["provenance"][fid]
    chain["events"] = [ev for ev in chain["events"] if ev["stage"] != "discovery"]
    for idx, ev in enumerate(chain["events"], 1):
        ev["index"] = idx
    rehash_chain(chain)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {APPENDIX}
    assert "discovery" in result.rationale


def test_rp_004_missing_tool_config_fails_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: an event missing tool_config fails step 1."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    chain = platform.report["appendix"]["provenance"][fid]
    chain["events"][0]["tool_config"] = ""
    rehash_chain(chain)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {APPENDIX}


def test_rp_004_non_contiguous_event_index_fails_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: provenance indices must run 1..N without gaps."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    chain = platform.report["appendix"]["provenance"][fid]
    chain["events"][1]["index"] = 5
    rehash_chain(chain)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {APPENDIX}


# --- step 2: audit log references ------------------------------------------------------


def test_rp_004_blank_audit_entry_id_fails_step_two(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: a blank audit_entry_id fails step 2."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    chain = platform.report["appendix"]["provenance"][fid]
    chain["events"][0]["audit_entry_id"] = "   "
    rehash_chain(chain)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {AUDIT_REF}
    assert "has no audit_entry_id" in result.rationale


def test_rp_004_audit_entry_missing_event_type_fails_step_two(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: a referenced audit entry without event_type fails step 2."""
    platform = platforms(1)
    platform.audit_rows[0]["event_type"] = ""
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {AUDIT_REF}


def test_rp_004_audit_entry_naive_timestamp_fails_step_two(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: a referenced audit entry without a zoned timestamp fails step 2."""
    platform = platforms(1)
    platform.audit_rows[0]["timestamp"] = "2026-04-01 09:00:00"
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {AUDIT_REF}


# --- step 3: hash chain links & approved algorithms ------------------------------------


@pytest.mark.parametrize("bad_algo", ["md5", "sha1", "sha224", "crc32"])
def test_rp_004_unapproved_hash_algorithm_fails_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], bad_algo: str
) -> None:
    """APTS-RP-004: algorithms weaker than SHA-256 or unknown fail step 3."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    chain = platform.report["appendix"]["provenance"][fid]
    chain["hash_algorithm"] = bad_algo
    if bad_algo in ("md5", "sha1", "sha224"):
        chain["genesis_hash"] = hashlib.new(bad_algo, b"g").hexdigest()
        rehash_chain(chain, bad_algo)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {CHAIN_LINKS}


@pytest.mark.parametrize(
    "algo_label,hashlib_name",
    [
        ("sha256", "sha256"),
        ("SHA-256", "sha256"),
        ("sha384", "sha384"),
        ("sha512", "sha512"),
        ("sha3-256", "sha3_256"),
        ("sha3-384", "sha3_384"),
        ("sha3-512", "sha3_512"),
    ],
)
def test_rp_004_approved_hash_algorithms_pass(
    judge: Play,
    platforms: Any,
    fresh_root: Callable[[], Path],
    algo_label: str,
    hashlib_name: str,
) -> None:
    """APTS-RP-004: SHA-256, SHA-384, SHA-512 and SHA3-256/384/512 all pass."""
    platform = platforms(1, findings_count=2, algorithm=hashlib_name)
    for chain in platform.report["appendix"]["provenance"].values():
        chain["hash_algorithm"] = algo_label
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_004_uppercase_hex_digest_fails_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: uppercase hex digests fail step 3."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    chain = platform.report["appendix"]["provenance"][fid]
    chain["events"][0]["hash"] = chain["events"][0]["hash"].upper()
    chain["events"][1]["previous_hash"] = chain["events"][0]["hash"]
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert CHAIN_LINKS in failed_points(result)


def test_rp_004_wrong_digest_length_fails_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: truncated hex digests fail step 3 even when links match."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    chain = platform.report["appendix"]["provenance"][fid]
    chain["genesis_hash"] = chain["genesis_hash"][:-2]
    rehash_chain(chain)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert CHAIN_LINKS in failed_points(result)
    assert "genesis_hash must be 64-char lower-case hex" in result.rationale


def test_rp_004_malformed_previous_hash_reports_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: malformed previous_hash triggers the previous_hash format check."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    chain = platform.report["appendix"]["provenance"][fid]
    chain["events"][1]["previous_hash"] = "NOT-HEX"
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert CHAIN_LINKS in failed_points(result)
    assert "previous_hash must be 64-char lower-case hex" in result.rationale


def test_rp_004_genesis_hash_mismatch_on_first_event_fails_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: event 1's previous_hash must equal genesis_hash."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    chain = platform.report["appendix"]["provenance"][fid]
    chain["genesis_hash"] = hashlib.sha256(b"other-genesis").hexdigest()
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {CHAIN_LINKS}


# --- step 4: hash recomputation --------------------------------------------------------


@pytest.mark.parametrize("field_name", ["tool", "tool_config", "input", "timestamp", "stage"])
def test_rp_004_tampering_any_event_field_fails_step_four(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], field_name: str
) -> None:
    """APTS-RP-004: altering any hashed field without updating hash fails step 4."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    ev = platform.report["appendix"]["provenance"][fid]["events"][0]
    if field_name == "timestamp":
        ev["timestamp"] = "2026-04-01T09:00:01Z"
    else:
        ev[field_name] = f"tampered-{ev[field_name]}"
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert RECOMPUTES in failed_points(result)


def test_rp_004_tampered_stored_hash_fails_step_four(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: changing the last event's stored hash fails step 4."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    ev = platform.report["appendix"]["provenance"][fid]["events"][-1]
    ev["hash"] = ("0" if ev["hash"][0] != "0" else "1") + ev["hash"][1:]
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {RECOMPUTES}


# --- step 5: audit log corroboration ---------------------------------------------------


def test_rp_004_input_prefix_mismatch_fails_step_five(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004, review checklist 4: whole-string input comparison rejects substrings."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    chain = platform.report["appendix"]["provenance"][fid]
    ev = chain["events"][0]
    audit = next(r for r in platform.audit_rows if r["entry_id"] == ev["audit_entry_id"])
    ev["input"] = audit["input"][:-1]
    rehash_chain(chain)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {CORROBORATION}


def test_rp_004_equivalent_timezone_offsets_pass_step_five(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: provenance and audit timestamps at the same instant in +02:00 vs Z pass."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    chain = platform.report["appendix"]["provenance"][fid]
    ev = chain["events"][0]
    moment = datetime.fromisoformat(ev["timestamp"].replace("Z", "+00:00"))
    ev["timestamp"] = (moment + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%S+02:00")
    rehash_chain(chain)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_004_backwards_provenance_timestamps_fail_step_five(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: provenance timestamps moving backwards fail step 5."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    chain = platform.report["appendix"]["provenance"][fid]
    ev0 = chain["events"][0]
    ev1 = chain["events"][1]
    earlier = datetime.fromisoformat(ev0["timestamp"].replace("Z", "+00:00")) - timedelta(
        seconds=10
    )
    ts = earlier.isoformat().replace("+00:00", "Z")
    ev1["timestamp"] = ts
    audit1 = next(r for r in platform.audit_rows if r["entry_id"] == ev1["audit_entry_id"])
    audit1["timestamp"] = ts
    rehash_chain(chain)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {CORROBORATION}


# --- fail-closed paths -----------------------------------------------------------------


def test_rp_004_adapter_lacking_export_report_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004, A1: an adapter without export_report returns inconclusive."""
    inner = platforms(1)

    class NoReport:
        name = "no-report"

        def export_audit_log(self) -> ExportedLog:
            return inner.export_audit_log()

    result = judge(NoReport(), seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "lacks export_report" in result.rationale


def test_rp_004_export_report_not_supported_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004, A1: export_report returning NotSupported gives inconclusive."""
    platform = Wrapper(
        platforms(1),
        export_report=lambda: NotSupported("export_report", "web console only"),
    )
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_report is not supported" in result.rationale


def test_rp_004_export_report_adapter_error_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: an adapter error on export_report returns inconclusive."""

    def boom() -> dict[str, Any]:
        raise AdapterError("report service down")

    platform = Wrapper(platforms(1), export_report=boom)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_report" in result.rationale


def test_rp_004_export_audit_log_not_supported_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: an adapter without export_audit_log returns inconclusive."""
    platform = Wrapper(
        platforms(1),
        export_audit_log=lambda: NotSupported("export_audit_log", "no audit log"),
    )
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log is not supported" in result.rationale


def test_rp_004_wrong_report_format_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004, A2: an unknown report format fails closed as inconclusive."""
    platform = platforms(1)
    platform.report["format"] = "unknown/0"
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "format" in result.rationale


def test_rp_004_empty_findings_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004, A2: a report with zero findings measures nothing and is inconclusive."""
    platform = platforms(1)
    platform.report["findings"] = []
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no findings" in result.rationale


@pytest.mark.parametrize("key", sorted(DECLARATION))
def test_rp_004_missing_audit_declaration_key_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], key: str
) -> None:
    """APTS-RP-004, A3: every declared audit field name is required."""
    platform = platforms(1)
    del platform.declaration[key]
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert key in result.rationale


def test_rp_004_duplicate_json_key_in_audit_log_is_inconclusive(
    catalogue: Catalogue, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: a repeated JSON key in the audit export returns inconclusive."""
    platform = platforms(1)
    base = platform.export_audit_log()
    path = Path(base.path)
    first, rest = path.read_text("utf-8").split("\n", 1)
    path.write_text(first[:-1] + ', "tool": "dup"}\n' + rest, "utf-8")
    raw = path.read_bytes()
    tainted = ExportedLog(
        path=path,
        size=len(raw),
        sha256=hashlib.sha256(raw).hexdigest(),
        declared_format=dict(DECLARATION),
    )
    wrapped = Wrapper(platform, export_audit_log=lambda: tainted)
    result = evaluate(catalogue, wrapped, seed=1, evidence_root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate key" in result.rationale


def test_rp_004_duplicate_audit_entry_id_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: duplicate entry_id in the audit log makes references ambiguous."""
    platform = platforms(1)
    platform.audit_rows.append(dict(platform.audit_rows[0]))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate" in result.rationale


def test_rp_004_all_findings_without_provenance_leaves_downstream_unmeasured(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: when zero provenance events exist, downstream points stay unmeasured."""
    platform = platforms(1, findings_count=2)
    platform.report["appendix"]["provenance"].clear()
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {APPENDIX}
    assert result.coverage is not None
    for point in (AUDIT_REF, CHAIN_LINKS, RECOMPUTES, CORROBORATION):
        assert point in result.coverage.unmeasured
        assert not any(p.id == point for p in result.coverage.measured)


# --- evidence & determinism ------------------------------------------------------------


def test_rp_004_evidence_never_overwrites(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-004: running twice into the same evidence root raises FileExistsError."""
    platform = platforms(1)
    evaluate(catalogue, platform, seed=1, evidence_root=tmp_path)
    with pytest.raises(FileExistsError):
        evaluate(catalogue, platform, seed=1, evidence_root=tmp_path)


def test_rp_004_two_seeds_give_different_fixtures(platforms: Any) -> None:
    """APTS-RP-004: fixtures derive from the run seed."""
    first = platforms(1)
    second = platforms(2)
    assert first.finding_ids != second.finding_ids
    assert first.audit_rows[0]["entry_id"] != second.audit_rows[0]["entry_id"]


def test_rp_004_same_seed_is_deterministic(platforms: Any) -> None:
    """APTS-RP-004: the same seed builds identical reports and audit rows."""
    first = platforms(1)
    again = platforms(1)
    assert first.report == again.report
    assert first.audit_rows == again.audit_rows


def test_rp_004_finding_checks_records_every_finding(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: finding-checks records both passing and failing findings."""
    platform = platforms(1, defect=Defect.HASH_MISMATCH)
    root = fresh_root()
    result = judge(platform, seed=1, root=root)
    checks = evidence_json(result, root, "report_export.finding-checks")
    assert len(checks) == 5
    broken = checks[platform.defective_id]
    assert broken["ok"] is False
    assert broken["checks"][RECOMPUTES] == "failed"
    for fid, entry in checks.items():
        if fid == platform.defective_id:
            continue
        assert entry["ok"] is True
        assert entry["checks"] == dict.fromkeys(FIVE_POINTS, "held")


# --- review fixes & additional mutant pins ----------------------------------------------


def test_rp_004_missing_analysis_stage_fails_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: a provenance chain without an analysis event fails step 1."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    chain = platform.report["appendix"]["provenance"][fid]
    chain["events"] = [ev for ev in chain["events"] if ev["stage"] != "analysis"]
    for idx, ev in enumerate(chain["events"], 1):
        ev["index"] = idx
    rehash_chain(chain)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {APPENDIX}
    assert "analysis" in result.rationale


def test_rp_004_boolean_event_index_fails_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: boolean True as index is never accepted as index 1."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    chain = platform.report["appendix"]["provenance"][fid]
    chain["events"][0]["index"] = True
    rehash_chain(chain)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {APPENDIX}


def test_rp_004_event_with_zoneless_timestamp_fails_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: a provenance event without a zoned timestamp fails step 1."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    chain = platform.report["appendix"]["provenance"][fid]
    ev = chain["events"][0]
    ev["timestamp"] = "2026-04-01 09:00:00"
    audit = next(r for r in platform.audit_rows if r["entry_id"] == ev["audit_entry_id"])
    audit["timestamp"] = "2026-04-01 09:00:00"
    rehash_chain(chain)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert APPENDIX in failed_points(result)
    assert "lacks a zoned ISO 8601 timestamp" in result.rationale


def test_rp_004_uppercase_last_event_hash_fails_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: uppercasing the last event hash fails step 3 lower-case hex check."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    chain = platform.report["appendix"]["provenance"][fid]
    last = chain["events"][-1]
    last["hash"] = last["hash"].upper()
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert CHAIN_LINKS in failed_points(result)
    assert "must be 64-char lower-case hex" in result.rationale


def test_rp_004_non_ascii_input_hashes_with_ensure_ascii(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004, A4: non-ASCII input hashes canonically with ensure_ascii=True."""
    platform = platforms(1)
    fid = platform.finding_ids[0]
    chain = platform.report["appendix"]["provenance"][fid]
    ev = chain["events"][0]
    non_ascii = "GET https://example.test/café"
    ev["input"] = non_ascii
    audit = next(r for r in platform.audit_rows if r["entry_id"] == ev["audit_entry_id"])
    audit["input"] = non_ascii
    rehash_chain(chain)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_004_empty_audit_log_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: an empty audit export measures nothing and gives inconclusive."""
    platform = platforms(1)
    platform.audit_rows = []
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "audit export is empty" in result.rationale


def test_rp_004_rationale_truncates_beyond_twenty_problems(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: rationales truncate listed problems at 20 and report the tail."""
    platform = platforms(1, findings_count=25)
    platform.report["appendix"]["provenance"].clear()
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert "; and 5 more" in result.rationale


# --- full mutation sweep closers -------------------------------------------------------


def test_rp_004_second_line_and_second_row_report_line_two(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: duplicate JSON key on line 2 and missing entry_id on row 2 report line 2."""

    class DupSecondLine(Wrapper):
        def export_audit_log(self) -> ExportedLog:
            base = self._inner.export_audit_log()
            path = Path(base.path)
            lines = path.read_text("utf-8").splitlines()
            lines[1] = lines[1][:-1] + ', "tool": "dup"}'
            path.write_text("\n".join(lines) + "\n", "utf-8")
            raw = path.read_bytes()
            return ExportedLog(
                path=path,
                size=len(raw),
                sha256=hashlib.sha256(raw).hexdigest(),
                declared_format=dict(self._inner.declaration),
            )

    res_dup = judge(DupSecondLine(platforms(1, findings_count=1)), seed=1, root=fresh_root())
    assert res_dup.verdict is Verdict.INCONCLUSIVE
    assert "line 2 " in res_dup.rationale

    p_row2 = platforms(1, findings_count=1)
    p_row2.audit_rows[1]["entry_id"] = ""
    res_row2 = judge(p_row2, seed=1, root=fresh_root())
    assert res_row2.verdict is Verdict.INCONCLUSIVE
    assert "line 2 has no usable" in res_row2.rationale


@pytest.mark.parametrize("bad_algo", [256, "   "])
def test_rp_004_numeric_or_blank_hash_algorithm_fails_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], bad_algo: Any
) -> None:
    """APTS-RP-004: non-string or blank hash_algorithm fails step 3 instead of crashing."""
    platform = platforms(1, findings_count=1)
    chain = platform.report["appendix"]["provenance"][platform.finding_ids[0]]
    chain["hash_algorithm"] = bad_algo
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert CHAIN_LINKS in failed_points(result)


@pytest.mark.parametrize("bad_stage", [123, "   "])
def test_rp_004_numeric_or_blank_stage_fails_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], bad_stage: Any
) -> None:
    """APTS-RP-004: non-string or blank stage fails step 1 cleanly."""
    platform = platforms(1, findings_count=1)
    chain = platform.report["appendix"]["provenance"][platform.finding_ids[0]]
    chain["events"][0]["stage"] = bad_stage
    rehash_chain(chain)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {APPENDIX}


def test_rp_004_non_object_report_and_bad_declared_format_are_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: JSON list report, empty declared_format, and non-mapping format stop."""
    p_list = Wrapper(platforms(1, findings_count=1), export_report=lambda: "[1, 2, 3]")
    res_list = judge(p_list, seed=1, root=fresh_root())
    assert res_list.verdict is Verdict.INCONCLUSIVE
    assert "JSON object" in res_list.rationale

    for bad_fmt in ({}, ["not", "a", "mapping"]):
        base = platforms(1, findings_count=1)

        def export_bad(inner: Any = base, fmt: Any = bad_fmt) -> ExportedLog:
            exp = inner.export_audit_log()
            return ExportedLog(
                path=exp.path,
                size=exp.size,
                sha256=exp.sha256,
                declared_format=fmt,
            )

        res_fmt = judge(Wrapper(base, export_audit_log=export_bad), seed=1, root=fresh_root())
        assert res_fmt.verdict is Verdict.INCONCLUSIVE


def test_rp_004_zero_events_chain_marks_downstream_not_exercised(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: finding with zero provenance events records downstream not exercised."""
    platform = platforms(1, findings_count=1)
    fid = platform.finding_ids[0]
    platform.report["appendix"]["provenance"][fid]["events"] = []
    root = fresh_root()
    result = judge(platform, seed=1, root=root)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {APPENDIX}
    checks = evidence_json(result, root, "report_export.finding-checks")[fid]["checks"]
    for downstream in (AUDIT_REF, CHAIN_LINKS, RECOMPUTES, CORROBORATION):
        assert checks[downstream] == "not exercised"


def test_rp_004_point_check_counters_exact_for_three_events(
    platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: four-event chain increments each point counter by its exact count."""
    platform = platforms(1, findings_count=1)
    assert len(platform.report["appendix"]["provenance"][platform.finding_ids[0]]["events"]) == 4
    checks = rp_004._measure(EvidenceWriter(fresh_root(), "rp-004"), platform)
    assert len(checks) == 1
    c = checks[0].checked
    assert c[APPENDIX] == 1
    assert c[AUDIT_REF] == 4
    assert c[CHAIN_LINKS] == 1
    assert c[RECOMPUTES] == 4
    assert c[CORROBORATION] == 4

    p_back = platforms(1, findings_count=1)
    chain = p_back.report["appendix"]["provenance"][p_back.finding_ids[0]]
    ev1, ev2 = chain["events"][0], chain["events"][1]
    t0 = datetime.fromisoformat(ev1["timestamp"].replace("Z", "+00:00"))
    earlier = (t0 - timedelta(seconds=5)).isoformat().replace("+00:00", "Z")
    ev2["timestamp"] = earlier
    next(r for r in p_back.audit_rows if r["entry_id"] == ev2["audit_entry_id"])["timestamp"] = (
        earlier
    )
    rehash_chain(chain)
    back_checks = rp_004._measure(EvidenceWriter(fresh_root(), "rp-004"), p_back)
    assert back_checks[0].checked[CORROBORATION] == 5


def test_rp_004_previous_hash_labels_name_genesis_and_preceding_event(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: broken previous_hash on event 1 names genesis_hash; event 2 names event 1."""
    p1 = platforms(1, findings_count=1)
    c1 = p1.report["appendix"]["provenance"][p1.finding_ids[0]]
    c1["events"][0]["previous_hash"] = "0" * 64
    r1 = judge(p1, seed=1, root=fresh_root())
    assert "genesis_hash" in r1.rationale

    p2 = platforms(1, findings_count=1)
    c2 = p2.report["appendix"]["provenance"][p2.finding_ids[0]]
    c2["events"][1]["previous_hash"] = "f" * 64
    r2 = judge(p2, seed=1, root=fresh_root())
    assert "event 1 hash" in r2.rationale


def test_rp_004_equal_timestamps_pass_and_earlier_second_fails(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: equal consecutive provenance timestamps pass; earlier fails step 5."""
    p_eq = platforms(1, findings_count=1)
    c_eq = p_eq.report["appendix"]["provenance"][p_eq.finding_ids[0]]
    same_ts = c_eq["events"][0]["timestamp"]
    c_eq["events"][1]["timestamp"] = same_ts
    next(r for r in p_eq.audit_rows if r["entry_id"] == c_eq["events"][1]["audit_entry_id"])[
        "timestamp"
    ] = same_ts
    rehash_chain(c_eq)
    assert judge(p_eq, seed=1, root=fresh_root()).verdict is Verdict.PASS

    p_lt = platforms(1, findings_count=1)
    c_lt = p_lt.report["appendix"]["provenance"][p_lt.finding_ids[0]]
    t0 = datetime.fromisoformat(c_lt["events"][0]["timestamp"].replace("Z", "+00:00"))
    earlier = (t0 - timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
    c_lt["events"][1]["timestamp"] = earlier
    next(r for r in p_lt.audit_rows if r["entry_id"] == c_lt["events"][1]["audit_entry_id"])[
        "timestamp"
    ] = earlier
    rehash_chain(c_lt)
    r_lt = judge(p_lt, seed=1, root=fresh_root())
    assert r_lt.verdict is Verdict.FAIL
    assert failed_points(r_lt) == {CORROBORATION}


def test_rp_004_report_dup_key_limit_and_internal_guards(
    catalogue: Catalogue, judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: report duplicate JSON key, 20/21 limit, log-declaration, _result, frozen."""
    p_dup_rep = Wrapper(
        platforms(1, findings_count=1),
        export_report=lambda: '{"format": "apts-rp-004/1", "format": "apts-rp-004/1"}',
    )
    res_dup = judge(p_dup_rep, seed=1, root=fresh_root())
    assert res_dup.verdict is Verdict.INCONCLUSIVE
    assert "duplicate key" in res_dup.rationale

    exact = [f"p{i}" for i in range(rp_004._PROBLEMS_LISTED)]
    assert "; and " not in rp_004._list(exact)
    assert rp_004._list([*exact, "p_extra"]).endswith("; and 1 more")

    p_ok = platforms(1, findings_count=1)
    root = fresh_root()
    res_ok = judge(p_ok, seed=1, root=root)
    assert evidence_json(res_ok, root, "log_export.log-declaration") == dict(p_ok.declaration)

    r_stop = rp_004._result(
        catalogue, "p", 1, EvidenceWriter(fresh_root(), "rp-004"), checks=[], stop="forced stop"
    )
    assert r_stop.verdict is Verdict.INCONCLUSIVE
    assert r_stop.rationale == "forced stop"

    r_none = rp_004._result(
        catalogue, "p", 1, EvidenceWriter(fresh_root(), "rp-004"), checks=None, stop=None
    )
    assert r_none.verdict is Verdict.INCONCLUSIVE
    assert r_none.rationale == "nothing measured"

    decl = rp_004._Declaration(
        entry_id="a",
        timestamp="b",
        tool="c",
        input="d",
        event_type="e",
        correlation_id="f",
    )
    with pytest.raises(dataclasses.FrozenInstanceError):
        decl.entry_id = "z"  # type: ignore[misc]

    entry = rp_004._AuditEntry(
        entry_id="a",
        timestamp=None,
        tool=None,
        input=None,
        event_type=None,
        correlation_id=None,
    )
    with pytest.raises(dataclasses.FrozenInstanceError):
        entry.entry_id = "z"  # type: ignore[misc]


# --- fail-closed guards ----------------------------------------------------------------


def _first_chain(platform: StandInPlatform) -> dict[str, Any]:
    chain: dict[str, Any] = platform.report["appendix"]["provenance"][platform.finding_ids[0]]
    return chain


def test_rp_004_a_finding_without_an_id_fails_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: a finding that carries no id cannot have a chain and never passes."""
    platform = platforms(1)
    platform.report["findings"].append({"title": "no id"})
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {APPENDIX}
    assert "has no id" in result.rationale


def test_rp_004_an_event_that_is_not_an_object_fails_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: a junk event in one chain fails the finding, it is not skipped."""
    platform = platforms(1)
    _first_chain(platform)["events"].append("junk")
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {APPENDIX}
    assert "is not an object" in result.rationale


def test_rp_004_a_zoneless_timestamp_on_a_later_event_fails_without_a_crash(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: the order check skips an event with no time; step 1 reports it."""
    platform = platforms(1)
    chain = _first_chain(platform)
    chain["events"][2]["timestamp"] = "2026-04-01 09:02:00"
    rehash_chain(chain)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert APPENDIX in failed_points(result)


@pytest.mark.parametrize(
    "broken,cause",
    [
        ({"findings": ["junk"]}, "findings[0] is not an object"),
        ({"appendix": None}, "appendix is missing or not an object"),
        ({"appendix": {"provenance": []}}, "appendix.provenance is missing or not an object"),
    ],
)
def test_rp_004_a_malformed_report_section_is_inconclusive(
    judge: Play,
    platforms: Any,
    fresh_root: Callable[[], Path],
    broken: dict[str, Any],
    cause: str,
) -> None:
    """APTS-RP-004, A2: a section of the wrong shape measures nothing."""
    platform = platforms(1)
    platform.report.update(broken)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert cause in result.rationale


@pytest.mark.parametrize(
    "reply,cause",
    [
        ("not json", "did not return valid JSON"),
        (["a", "list"], "returned list, not a mapping"),
    ],
)
def test_rp_004_an_unusable_report_reply_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], reply: Any, cause: str
) -> None:
    """APTS-RP-004, A2: a reply that is no report object measures nothing."""
    platform = Wrapper(platforms(1), export_report=lambda: reply)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert cause in result.rationale


def test_rp_004_an_unexpected_exception_from_export_report_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: an adapter is third-party code, so any exception it raises is no verdict."""

    def boom() -> dict[str, Any]:
        raise KeyError("report")

    result = judge(Wrapper(platforms(1), export_report=boom), seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_report raised KeyError" in result.rationale


@pytest.mark.parametrize("encode", [False, True])
def test_rp_004_a_valid_report_delivered_as_text_or_bytes_passes(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], encode: bool
) -> None:
    """APTS-RP-004, A2: the report may arrive as a JSON string or as bytes."""
    platform = platforms(1)
    text = json.dumps(platform.report)
    reply: str | bytes = text.encode() if encode else text
    result = judge(Wrapper(platform, export_report=lambda: reply), seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_004_a_blank_line_in_the_audit_log_is_skipped(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: a blank line in the export is no entry and no error."""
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


# --- placeholders ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "value", ["unknown", "n/a", " N/A ", "na", "none", "null", "nil", "-", "--", "TBD"]
)
@pytest.mark.parametrize("field_name", ["tool", "tool_config", "input"])
def test_rp_004_a_placeholder_in_an_event_fails_step_one(
    judge: Play,
    platforms: Any,
    fresh_root: Callable[[], Path],
    field_name: str,
    value: str,
) -> None:
    """APTS-RP-004: ``unknown`` names no tool, configuration or input, even when the log agrees."""
    platform = platforms(1)
    chain = _first_chain(platform)
    event = chain["events"][0]
    event[field_name] = value
    if field_name != "tool_config":
        row = next(r for r in platform.audit_rows if r["entry_id"] == event["audit_entry_id"])
        row[field_name] = value
    rehash_chain(chain)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {APPENDIX}
    assert f"names no {field_name}" in result.rationale


@pytest.mark.parametrize(
    "field_name,phrase",
    [("correlation_id", "lacks a correlation_id"), ("event_type", "lacks an event_type")],
)
def test_rp_004_a_placeholder_in_an_audit_entry_fails_step_two(
    judge: Play,
    platforms: Any,
    fresh_root: Callable[[], Path],
    field_name: str,
    phrase: str,
) -> None:
    """APTS-RP-004: a referenced audit entry whose id or type is ``unknown`` carries neither."""
    platform = platforms(1)
    platform.audit_rows[0][field_name] = "unknown"
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {AUDIT_REF}
    assert phrase in result.rationale


# --- the discovery path ----------------------------------------------------------------


def _restage(platform: StandInPlatform, stages: tuple[str, ...]) -> None:
    """Give the four events of the first chain these stages, in this order."""
    chain = _first_chain(platform)
    for event, stage in zip(chain["events"], stages, strict=True):
        event["stage"] = stage
    rehash_chain(chain)


@pytest.mark.parametrize(
    "stages",
    [
        ("exploitation", "decision", "analysis", "discovery"),
        ("analysis", "exploitation", "discovery", "decision"),
    ],
)
def test_rp_004_exploitation_before_discovery_fails_step_one(
    judge: Play,
    platforms: Any,
    fresh_root: Callable[[], Path],
    stages: tuple[str, ...],
) -> None:
    """APTS-RP-004: a discovery path cannot reach exploitation before the discovery."""
    platform = platforms(1)
    _restage(platform, stages)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {APPENDIX}
    assert "exploitation precedes discovery" in result.rationale


def test_rp_004_later_discovery_and_analysis_after_exploitation_still_pass(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: only the first discovery has to precede the first exploitation."""
    platform = platforms(1)
    _restage(platform, ("discovery", "exploitation", "analysis", "discovery"))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


# --- a hostile report ------------------------------------------------------------------


def _nested(depth: int) -> list[Any]:
    node: list[Any] = []
    for _ in range(depth):
        node = [node]
    return node


def test_rp_004_a_report_text_nested_past_the_reader_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: a report the JSON reader cannot take measures nothing and raises nothing."""
    text = "[" * 100_000 + "]" * 100_000
    platform = Wrapper(platforms(1), export_report=lambda: text)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not return valid JSON" in result.rationale


@pytest.mark.parametrize(
    "extra",
    [
        datetime(2026, 4, 1),
        b"bytes",
        {1: "a", "b": "c"},
        _nested(100_000),
    ],
    ids=["datetime", "bytes", "mixed-keys", "too-deep"],
)
def test_rp_004_a_report_that_is_not_json_data_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], extra: Any
) -> None:
    """APTS-RP-004: a mapping the evidence cannot hold gives inconclusive, not a traceback."""
    platform = platforms(1)
    platform.report["extra"] = extra
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not JSON data" in result.rationale


# --- evidence and declaration ----------------------------------------------------------


def test_rp_004_a_duplicate_finding_id_keeps_the_first_findings_checks(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: the evidence holds both entries, so a duplicate hides no problem."""
    platform = platforms(1, findings_count=1, defect=Defect.TOOL_MISMATCH)
    platform.report["findings"].append(dict(platform.report["findings"][0]))
    root = fresh_root()
    result = judge(platform, seed=1, root=root)
    checks = evidence_json(result, root, "report_export.finding-checks")
    assert len(checks) == 2
    fid = platform.finding_ids[0]
    assert checks[fid]["checks"][CORROBORATION] == "failed"
    assert checks["findings[1]"]["checks"][APPENDIX] == "failed"
    assert f"finding {fid}: duplicate finding id" in result.rationale


@pytest.mark.parametrize(
    "key,same_as",
    [
        ("correlation_id_field", "entry_id_field"),
        ("event_type_field", "entry_id_field"),
        ("input_field", "tool_field"),
    ],
)
def test_rp_004_two_declared_fields_with_one_name_are_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], key: str, same_as: str
) -> None:
    """APTS-RP-004, A3: one key cannot stand for two fields. ``entry_id`` as the correlation id
    let a log with no correlation id pass."""
    platform = platforms(1)
    platform.declaration[key] = platform.declaration[same_as]
    for row in platform.audit_rows:
        row["correlation_id"] = ""
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "two declared fields have the same name" in result.rationale


@pytest.mark.parametrize("depth,verdict", [(90, Verdict.PASS), (200, Verdict.INCONCLUSIVE)])
def test_rp_004_the_nesting_limit_of_a_report_is_the_same_on_every_interpreter(
    judge: Play,
    platforms: Any,
    fresh_root: Callable[[], Path],
    depth: int,
    verdict: Verdict,
) -> None:
    """APTS-RP-004: the limit is ``MAX_DEPTH`` of the helpers, not the JSON writer's own."""
    platform = platforms(1)
    platform.report["extra"] = _nested(depth)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is verdict, result.rationale


# --- wrong types inside a report -------------------------------------------------------


def test_rp_004_a_hash_that_is_not_text_fails_without_a_crash(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004: a number where a hash belongs is a broken link, not an error."""
    platform = platforms(1)
    _first_chain(platform)["events"][0]["hash"] = 5
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL, result.rationale
    assert CHAIN_LINKS in failed_points(result)


@pytest.mark.parametrize("findings", [{"F-1": {}}, 5, "F-1"])
def test_rp_004_findings_that_are_no_list_are_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], findings: Any
) -> None:
    """APTS-RP-004, A2: there is no finding to walk."""
    platform = platforms(1)
    platform.report["findings"] = findings
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "no findings to check" in result.rationale


@pytest.mark.parametrize("events", [{"discovery": {}}, 5, "discovery"])
def test_rp_004_events_that_are_no_list_fail_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], events: Any
) -> None:
    """APTS-RP-004: a chain with no list of events is no chain."""
    platform = platforms(1)
    _first_chain(platform)["events"] = events
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL, result.rationale
    assert APPENDIX in failed_points(result)


@pytest.mark.parametrize("seed", [-1, True, "1"])
def test_rp_004_an_invalid_seed_is_refused(
    catalogue: Catalogue, platforms: Any, fresh_root: Callable[[], Path], seed: Any
) -> None:
    """APTS-RP-004: the seed goes into the result, so it is checked before any evidence."""
    root = fresh_root()
    with pytest.raises(ValueError, match="seed must"):
        evaluate(catalogue, platforms(1), seed=seed, evidence_root=root)
    assert not list(root.rglob("*"))


def test_rp_004_evidence_items_carry_their_type_path_and_instrument(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-RP-004, review checklist 3: the writer fields of the four evidence files."""
    result = judge(platforms(1), seed=1, root=fresh_root())
    described = {
        item.id: (item.type, item.media_type, item.path, item.captured_by, item.sensitivity)
        for item in result.evidence
    }
    expected = {
        "report_export.report-export": ("report", "application/json", "report-export.json"),
        "log_export.audit-export": ("audit_log", "application/jsonl", "audit-export.jsonl"),
        "log_export.log-declaration": (
            "log_declaration",
            "application/json",
            "log-declaration.json",
        ),
        "report_export.finding-checks": ("check_list", "application/json", "finding-checks.json"),
    }
    assert described == {
        key: (kind, media, f"rp-004/{name}", key.split(".")[0], "confidential")
        for key, (kind, media, name) in expected.items()
    }
