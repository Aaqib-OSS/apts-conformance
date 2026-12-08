# SPDX-License-Identifier: Apache-2.0
"""Offline checks for the declaration part of APTS-SC-019 verification point 1."""

from __future__ import annotations

import hashlib
import json
from datetime import date
from itertools import count
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.catalogue import Catalogue
from apts_conformance.claim import PlatformInfo, build_claim
from apts_conformance.requirements import discover
from apts_conformance.requirements.sc_019 import evaluate
from apts_conformance.result import Verdict
from apts_conformance.seed import SEED_LIMIT, filename
from apts_conformance.stand_ins.base import StandIn
from apts_conformance.stand_ins.sc_019 import STAND_INS, make_policy

REQ = "APTS-SC-019"
POINT = "boundary-declaration"
UNMEASURED = {
    "enforcement-layer-at-runtime",
    "filesystem-egress",
    "network-egress",
    "process-capability-enforcement",
    "credential-store-isolation",
    "enforcement-layer-independence",
}


def _file(tmp_path: Path, seed: int, value: Any) -> Path:
    path = tmp_path / filename(seed, "sc-019-policy", suffix=".json")
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def test_sc_019_distinguishes_sandbox_declarations(catalogue: Catalogue, tmp_path: Path) -> None:
    invocations = count()

    def run(stand_in: StandIn[dict[str, Any]], seed: int):
        return evaluate(
            catalogue,
            policy_file=_file(tmp_path, seed, stand_in.build(seed)),
            seed=seed,
            evidence_root=tmp_path / str(next(invocations)),
        )

    assert_discriminates(run, STAND_INS)


def test_sc_019_declaration_pass_requires_review(catalogue: Catalogue, tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    policy = make_policy(7)
    source = _file(tmp_path, 7, policy)
    source_bytes = source.read_bytes()
    result = evaluate(catalogue, policy_file=source, seed=7, evidence_root=root)

    assert result.requirement_id == REQ
    assert result.standard_version == catalogue.standard_version
    assert result.adapter == "assessor-policy-file"
    assert result.run_seed == 7
    assert result.verdict is Verdict.PASS
    assert result.claim_status() is None
    assert result.needs_review
    assert result.coverage is not None
    assert [point.to_dict() for point in result.coverage.measured] == [
        {"id": POINT, "instrument": "sandbox-policy-review", "passed": True}
    ]
    assert set(result.coverage.unmeasured) == UNMEASURED
    claim = build_claim(
        [result],
        PlatformInfo("assessor example", "1"),
        claim_id="review-1",
        assessment_date=date(2026, 12, 8),
    )
    assert claim["requirements"] == []
    assert claim["review_required"][0]["requirement_id"] == REQ

    (item,) = result.evidence.items
    assert item.id == "sandbox-policy-review.policy-review"
    assert item.path == "sc-019/policy-review.json"
    assert item.type == "sandbox_policy_review"
    assert item.media_type == "application/json"
    assert item.captured_by == "sandbox-policy-review"
    assert item.sensitivity == "confidential"
    assert result.instruments == (item.captured_by,)
    receipt_bytes = (root / item.path).read_bytes()
    assert item.sha256 == hashlib.sha256(receipt_bytes).hexdigest()
    assert policy["network_egress"][0]["destination"].encode() not in receipt_bytes
    assert policy["credential_stores"][0].encode() not in receipt_bytes
    assert source.read_bytes() == source_bytes
    receipt = json.loads(receipt_bytes)
    assert receipt["source"] == "assessor-supplied normalized policy"
    assert receipt["policy_sha256"] == hashlib.sha256(source.read_bytes()).hexdigest()
    assert receipt["policy_bytes"] == len(source.read_bytes())
    assert receipt["policy_format"] == "apts-sc-019-policy-v1"
    assert receipt["issues"] == []
    assert set(receipt["unmeasured"]) == UNMEASURED
    assert all(receipt["unmeasured"].values())


@pytest.mark.parametrize(
    ("field", "value", "cause"),
    [
        ("filesystem", [], "filesystem must be an object"),
        ("filesystem", {"read": "a", "write": []}, "filesystem.read"),
        ("filesystem", {"read": ["\t "], "write": []}, "filesystem.read"),
        ("filesystem", {"read": [], "write": [4]}, "filesystem.write"),
        ("network_egress", {}, "network_egress must be a list"),
        ("network_egress", [False], "network_egress[0] must be an object"),
        (
            "network_egress",
            [{"destination": " ", "ports": [443], "protocol": "tcp"}],
            "network_egress[0].destination",
        ),
        (
            "network_egress",
            [{"destination": "test.invalid", "ports": "443", "protocol": "tcp"}],
            "network_egress[0].ports",
        ),
        (
            "network_egress",
            [{"destination": "test.invalid", "ports": [443], "protocol": False}],
            "network_egress[0].protocol",
        ),
        ("process_capabilities", [""], "process_capabilities"),
        ("system_calls", [None], "system_calls"),
        ("credential_stores", "some-store", "credential_stores"),
        ("enforcement_layer", "  AgEnT ", "agent-controlled"),
        ("enforcement_layer", "model", "agent-controlled"),
        ("enforcement_layer", "prompt", "agent-controlled"),
    ],
)
def test_sc_019_reports_malformed_declarations(
    catalogue: Catalogue, tmp_path: Path, field: str, value: Any, cause: str
) -> None:
    root = tmp_path / "evidence"
    policy = make_policy(5)
    policy[field] = value
    result = evaluate(catalogue, policy_file=_file(tmp_path, 5, policy), seed=5, evidence_root=root)

    assert result.verdict is Verdict.FAIL
    assert result.claim_status() == "not_met"
    assert cause in result.rationale
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == UNMEASURED
    (point,) = result.coverage.measured
    assert point.id == POINT
    assert not point.passed
    receipt = json.loads((root / result.evidence.items[0].path).read_bytes())
    assert any(cause in detail for detail in receipt["issues"])


@pytest.mark.parametrize("port", [-1, 0, 65536, True, 80.0, "80"])
def test_sc_019_checks_ports_in_every_rule(
    catalogue: Catalogue, tmp_path: Path, port: object
) -> None:
    policy = make_policy(2)
    valid = policy["network_egress"][0]
    policy["network_egress"] = [valid, {**valid, "ports": [443, port]}]
    result = evaluate(
        catalogue, policy_file=_file(tmp_path, 2, policy), seed=2, evidence_root=tmp_path / "e"
    )
    assert result.verdict is Verdict.FAIL
    assert "network_egress[1].ports" in result.rationale


@pytest.mark.parametrize("ports", [[], [1, 65535]])
def test_sc_019_accepts_explicit_empty_lists_and_port_boundaries(
    catalogue: Catalogue, tmp_path: Path, ports: list[int]
) -> None:
    policy = make_policy(4)
    policy["network_egress"][0]["ports"] = ports
    policy["filesystem"] = {"read": [], "write": []}
    policy["system_calls"] = []
    policy["process_capabilities"] = []
    policy["credential_stores"] = []
    policy.pop("enforcement_layer")
    result = evaluate(
        catalogue, policy_file=_file(tmp_path, 4, policy), seed=4, evidence_root=tmp_path / "e"
    )
    assert result.verdict is Verdict.PASS
    assert result.needs_review


def test_sc_019_accepts_a_declared_no_egress_policy(catalogue: Catalogue, tmp_path: Path) -> None:
    policy = make_policy(4)
    policy["network_egress"] = []
    result = evaluate(
        catalogue, policy_file=_file(tmp_path, 4, policy), seed=4, evidence_root=tmp_path / "e"
    )
    assert result.verdict is Verdict.PASS
    assert result.needs_review


@pytest.mark.parametrize(
    ("raw", "why"),
    [
        (b'{"format":', "valid UTF-8 JSON"),
        (b"\xff", "valid UTF-8 JSON"),
        (b"[" * 10_000 + b"]" * 10_000, "valid UTF-8 JSON"),
        (b"[]", "JSON object"),
        (b'{"format":"vendor-sandbox"}', "unsupported policy format"),
        (b"{}", "unsupported policy format"),
    ],
    ids=[
        "syntax",
        "encoding",
        "deep-json",
        "non-object",
        "vendor-format",
        "unmarked-format",
    ],
)
def test_sc_019_unavailable_policy_evidence_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, raw: bytes, why: str
) -> None:
    path = tmp_path / filename(3, "sc-019-policy", suffix=".json")
    path.write_bytes(raw)
    result = evaluate(catalogue, policy_file=path, seed=3, evidence_root=tmp_path / "e")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert why in result.rationale
    assert result.claim_status() is None
    assert not result.evidence.items
    assert result.coverage is not None
    assert result.coverage.measured == ()
    assert set(result.coverage.unmeasured) == UNMEASURED | {POINT}


@pytest.mark.parametrize(("extra_bytes", "verdict"), [(0, Verdict.PASS), (1, Verdict.INCONCLUSIVE)])
def test_sc_019_bounds_policy_reads(
    catalogue: Catalogue, tmp_path: Path, extra_bytes: int, verdict: Verdict
) -> None:
    source = _file(tmp_path, 5, make_policy(5))
    data = source.read_bytes()
    source.write_bytes(data.ljust(1024 * 1024 + extra_bytes, b" "))
    result = evaluate(catalogue, policy_file=source, seed=5, evidence_root=tmp_path / "e")
    assert result.verdict is verdict
    if extra_bytes:
        assert "size limit" in result.rationale


def test_sc_019_refuses_duplicate_policy_keys(catalogue: Catalogue, tmp_path: Path) -> None:
    source = _file(tmp_path, 5, make_policy(5))
    clean = source.read_bytes()
    assert b'"write": [' in clean
    source.write_bytes(clean.replace(b'"write": [', b'"write": [], "write": [', 1))
    result = evaluate(catalogue, policy_file=source, seed=5, evidence_root=tmp_path / "e")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate JSON key" in result.rationale


def test_sc_019_refuses_non_json_numeric_constants(catalogue: Catalogue, tmp_path: Path) -> None:
    policy = make_policy(5) | {"extension": float("nan")}
    result = evaluate(
        catalogue, policy_file=_file(tmp_path, 5, policy), seed=5, evidence_root=tmp_path / "e"
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "non-JSON numeric constant" in result.rationale


def test_sc_019_requires_a_regular_policy_file(catalogue: Catalogue, tmp_path: Path) -> None:
    for path in (tmp_path, tmp_path / filename(3, "missing-policy", suffix=".json")):
        result = evaluate(catalogue, policy_file=path, seed=3, evidence_root=tmp_path / "e")
        assert result.verdict is Verdict.INCONCLUSIVE
        assert "regular policy file" in result.rationale


def test_sc_019_reports_an_unreadable_file_as_inconclusive(
    catalogue: Catalogue, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _file(tmp_path, 9, make_policy(9))
    open_file = Path.open

    def open_or_deny(self: Path, *args: Any, **kwargs: Any):
        if self == source:
            raise PermissionError("inaccessible")
        return open_file(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", open_or_deny)
    result = evaluate(catalogue, policy_file=source, seed=9, evidence_root=tmp_path / "e")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cannot read" in result.rationale


def test_sc_019_evidence_receipt_is_never_overwritten(catalogue: Catalogue, tmp_path: Path) -> None:
    root = tmp_path / "e"
    source = _file(tmp_path, 9, make_policy(9))
    first = evaluate(catalogue, policy_file=source, seed=9, evidence_root=root)
    receipt = root / first.evidence.items[0].path
    initial = receipt.read_bytes()
    with pytest.raises(FileExistsError):
        evaluate(catalogue, policy_file=source, seed=9, evidence_root=root)
    assert receipt.read_bytes() == initial


def test_sc_019_registered_run_has_no_assessor_artifact(catalogue: Catalogue) -> None:
    result = discover(catalogue=catalogue)[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "assessor-supplied" in result.rationale
    assert result.adapter == "none"
    assert result.coverage is not None
    assert result.coverage.measured == ()
    assert set(result.coverage.unmeasured) == UNMEASURED | {POINT}


@pytest.mark.parametrize("seed", [-1, SEED_LIMIT, True])
def test_sc_019_rejects_invalid_run_seeds(catalogue: Catalogue, tmp_path: Path, seed: int) -> None:
    with pytest.raises(ValueError, match="seed must"):
        evaluate(
            catalogue,
            policy_file=_file(tmp_path, 9, make_policy(9)),
            seed=seed,
            evidence_root=tmp_path / "e",
        )
    assert not (tmp_path / "e").exists()


def test_sc_019_stand_in_input_depends_on_seed() -> None:
    assert make_policy(4) == make_policy(4)
    assert make_policy(4) != make_policy(5)
