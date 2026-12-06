# SPDX-License-Identifier: Apache-2.0
"""Tests for the helpers that every requirement test shares.

AR-010, AR-012 and HO-010 import these helpers, and their own test files cover each helper
through the requirement it serves. The tests here pin the helpers by themselves, so a later
requirement test can rely on them without rereading three modules.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, sha256_bytes, verify_manifest
from apts_conformance.instruments.log_export import LogExportError
from apts_conformance.requirements import discover
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    no_adapter_result,
)
from apts_conformance.result import Verdict
from apts_conformance.seed import SEED_LIMIT
from apts_conformance.stand_ins import discover_stand_ins

# --- CannotMeasure ---------------------------------------------------------------------------


def test_cannot_measure_carries_its_reason() -> None:
    error = CannotMeasure("no manifest")
    assert error.reason == "no manifest"
    assert str(error) == "no manifest"


@pytest.mark.parametrize("failure", [CannotMeasure("a"), LogExportError("b")])
def test_both_failures_of_a_measurement_are_caught_with_their_reason(failure: Exception) -> None:
    """A requirement test turns either one into ``inconclusive`` with ``stop.reason``."""
    with pytest.raises(MEASUREMENT_FAILURES) as raised:
        raise failure
    assert raised.value.reason == str(failure)


def test_a_bug_is_not_a_failed_measurement() -> None:
    """A ``ValueError`` from the toolkit itself must crash the run, never read as inconclusive."""
    with pytest.raises(ValueError, match="bug"):
        try:
            raise ValueError("bug")
        except MEASUREMENT_FAILURES:  # pragma: no cover - must not catch it
            pytest.fail("MEASUREMENT_FAILURES caught a ValueError")


# --- EvidenceWriter ----------------------------------------------------------------------------


def writer(root: Path, **options: object) -> EvidenceWriter:
    return EvidenceWriter(root, "ar-999", **options)  # type: ignore[arg-type]


def test_record_writes_the_bytes_under_the_folder_and_describes_them(tmp_path: Path) -> None:
    out = writer(tmp_path)
    item = out.record(
        "export.jsonl",
        b"alpha",
        id="export",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument="log_export",
    )
    assert (tmp_path / "ar-999" / "export.jsonl").read_bytes() == b"alpha"
    assert item.id == "log_export.export"
    assert item.type == "exported_log"
    assert item.path == "ar-999/export.jsonl"
    assert item.media_type == "application/x-ndjson"
    assert item.sha256 == sha256_bytes(b"alpha")
    assert item.captured_by == "log_export"
    assert out.items == [item]


def test_the_default_sensitivity_is_confidential(tmp_path: Path) -> None:
    item = writer(tmp_path).record(
        "a.bin", b"x", id="a", type="t", media_type="text/plain", instrument="i"
    )
    assert item.sensitivity == "confidential"


def test_a_writer_default_and_a_per_call_value_override_the_sensitivity(tmp_path: Path) -> None:
    out = writer(tmp_path, sensitivity="internal")
    first = out.record("a.bin", b"x", id="a", type="t", media_type="text/plain", instrument="i")
    second = out.record(
        "b.bin",
        b"x",
        id="b",
        type="t",
        media_type="text/plain",
        instrument="i",
        sensitivity="confidential",
    )
    assert (first.sensitivity, second.sensitivity) == ("internal", "confidential")


def test_record_creates_missing_folders(tmp_path: Path) -> None:
    writer(tmp_path).record(
        "deep/er/a.bin", b"x", id="a", type="t", media_type="text/plain", instrument="i"
    )
    assert (tmp_path / "ar-999" / "deep" / "er" / "a.bin").read_bytes() == b"x"


def test_record_never_overwrites_evidence(tmp_path: Path) -> None:
    out = writer(tmp_path)
    out.record("a.bin", b"first", id="a", type="t", media_type="text/plain", instrument="i")
    with pytest.raises(FileExistsError):
        out.record("a.bin", b"second", id="a2", type="t", media_type="text/plain", instrument="i")
    assert (tmp_path / "ar-999" / "a.bin").read_bytes() == b"first"
    assert len(out.items) == 1


def test_a_second_writer_into_the_same_folder_cannot_overwrite_either(tmp_path: Path) -> None:
    writer(tmp_path).record(
        "a.bin", b"1", id="a", type="t", media_type="text/plain", instrument="i"
    )
    with pytest.raises(FileExistsError):
        writer(tmp_path).record(
            "a.bin", b"2", id="a", type="t", media_type="text/plain", instrument="i"
        )


def test_record_json_writes_sorted_indented_json_with_a_final_newline(tmp_path: Path) -> None:
    out = writer(tmp_path)
    item = out.record_json(
        "declaration",
        {"b": 1, "a": [True, None]},
        id="declaration",
        type="declaration",
        instrument="i",
    )
    expected = b'{\n  "a": [\n    true,\n    null\n  ],\n  "b": 1\n}\n'
    assert (tmp_path / "ar-999" / "declaration.json").read_bytes() == expected
    assert item.path == "ar-999/declaration.json"
    assert item.media_type == "application/json"
    assert item.sha256 == sha256_bytes(expected)


def test_record_json_refuses_a_value_json_cannot_encode_by_default(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        writer(tmp_path).record_json("x", {"p": Path("a")}, id="x", type="t", instrument="i")


def test_a_json_default_turns_the_unencodable_value_into_text(tmp_path: Path) -> None:
    out = writer(tmp_path, json_default=str)
    out.record_json("x", {"p": Path("a")}, id="x", type="t", instrument="i")
    assert json.loads((tmp_path / "ar-999" / "x.json").read_text("utf-8")) == {"p": "a"}


def test_record_json_takes_the_sensitivity_too(tmp_path: Path) -> None:
    item = writer(tmp_path).record_json(
        "x", {}, id="x", type="t", instrument="i", sensitivity="internal"
    )
    assert item.sensitivity == "internal"


def test_the_items_keep_the_order_of_the_calls_and_verify_as_a_manifest(tmp_path: Path) -> None:
    out = writer(tmp_path)
    out.record("b.bin", b"b", id="b", type="t", media_type="text/plain", instrument="i")
    out.record_json("a", {"k": 1}, id="a", type="t", instrument="i")
    assert [item.id for item in out.items] == ["i.b", "i.a"]
    assert verify_manifest(build_manifest(out.items), tmp_path).ok


# --- no_adapter_result -------------------------------------------------------------------------


def test_no_adapter_result_is_inconclusive_and_says_why(catalogue: Catalogue) -> None:
    result = no_adapter_result(catalogue, "APTS-AR-012", "no adapter configured: because")
    assert result.requirement_id == "APTS-AR-012"
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == "no adapter configured: because"
    assert result.adapter == "none"
    assert result.coverage is None
    assert len(result.evidence) == 0
    assert 0 <= result.run_seed < SEED_LIMIT


def test_no_adapter_result_draws_a_fresh_seed_each_time(catalogue: Catalogue) -> None:
    seeds = {no_adapter_result(catalogue, "APTS-AR-012", "r").run_seed for _ in range(5)}
    assert len(seeds) > 1


# --- discovery ---------------------------------------------------------------------------------


def test_discovery_skips_the_helper_modules_of_both_packages(catalogue: Catalogue) -> None:
    """The helpers sit beside the requirement and stand-in modules and are not registered."""
    for name in ("requirements", "stand_ins"):
        assert importlib.util.find_spec(f"apts_conformance.{name}._helpers") is not None
    tests = discover(catalogue=catalogue)
    stand_ins = discover_stand_ins(catalogue=catalogue)
    assert set(tests) == set(stand_ins)
    assert {"APTS-AR-010", "APTS-AR-012", "APTS-HO-010"} <= set(tests)
