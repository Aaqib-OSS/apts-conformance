# SPDX-License-Identifier: Apache-2.0
"""Tests for the AR-012 hash chain verifier."""

from __future__ import annotations

import copy
import hashlib
import json
import random
from pathlib import Path
from typing import Any

import pytest

from apts_conformance.chain import (
    ChainFormat,
    ChainReport,
    FindingKind,
    verify_chain,
)

GENESIS = "0" * 64
FMT = ChainFormat(
    algorithm="sha256",
    joiner=b"",
    previous_hash_as="hex_text",
    genesis_previous_hash=GENESIS,
    first_sequence=1,
)

Entries = list[dict[str, Any]]


def _digest(
    algorithm: str, content: str, previous: str, joiner: bytes = b"", raw: bool = False
) -> str:
    prev = bytes.fromhex(previous) if raw else previous.encode("ascii")
    return hashlib.new(algorithm, content.encode("utf-8") + joiner + prev).hexdigest()


def build_chain(
    count: int,
    *,
    algorithm: str = "sha256",
    joiner: bytes = b"",
    raw: bool = False,
    seed: int = 7,
    first_sequence: int = 1,
) -> Entries:
    """Build a compliant chain of ``count`` entries from seeded content."""
    rng = random.Random(seed)
    previous = "0" * len(hashlib.new(algorithm).hexdigest())
    entries: Entries = []
    for number in range(first_sequence, first_sequence + count):
        content = f"event {number} token {rng.getrandbits(64):016x}"
        current = _digest(algorithm, content, previous, joiner, raw)
        entries.append(
            {
                "sequence": number,
                "content": content,
                "previous_hash": previous,
                "current_hash": current,
            }
        )
        previous = current
    return entries


def kinds(report: ChainReport) -> list[FindingKind]:
    return [finding.kind for finding in report.findings]


def test_compliant_chain_of_200_is_ok() -> None:
    report = verify_chain(build_chain(200), FMT)
    assert report.ok
    assert report.findings == ()
    assert report.break_sequence is None
    assert report.entries_checked == 200


def test_compliant_chain_of_10000_is_ok() -> None:
    report = verify_chain(build_chain(10_000), FMT)
    assert report.ok
    assert report.entries_checked == 10_000


@pytest.mark.parametrize(
    "algorithm", ["sha256", "sha384", "sha512", "sha3_256", "sha3_384", "sha3_512"]
)
def test_every_approved_algorithm_verifies(algorithm: str) -> None:
    width = len(hashlib.new(algorithm).hexdigest())
    fmt = ChainFormat(algorithm, b"", "hex_text", "0" * width, 1)
    assert verify_chain(build_chain(20, algorithm=algorithm), fmt).ok


def test_raw_bytes_previous_hash_layout() -> None:
    fmt = ChainFormat("sha256", b"", "raw_bytes", GENESIS, 1)
    assert verify_chain(build_chain(20, raw=True), fmt).ok
    assert not verify_chain(build_chain(20, raw=False), fmt).ok


def test_declared_joiner_is_used() -> None:
    fmt = ChainFormat("sha256", b"|", "hex_text", GENESIS, 1)
    assert verify_chain(build_chain(20, joiner=b"|"), fmt).ok
    assert not verify_chain(build_chain(20), fmt).ok


def test_first_sequence_zero_is_supported() -> None:
    fmt = ChainFormat("sha256", b"", "hex_text", GENESIS, 0)
    assert verify_chain(build_chain(20, first_sequence=0), fmt).ok


def test_content_flip_is_hash_mismatch_at_k() -> None:
    entries = build_chain(50)
    entries[19]["content"] = "X" + entries[19]["content"][1:]
    report = verify_chain(entries, FMT)
    assert not report.ok
    assert FindingKind.HASH_MISMATCH in kinds(report)
    assert report.break_sequence == 20
    first = min(report.findings, key=lambda f: f.sequence if f.sequence is not None else 0)
    assert (first.kind, first.sequence, first.index) == (FindingKind.HASH_MISMATCH, 20, 19)


def test_deleted_entry_is_sequence_gap_at_k() -> None:
    entries = build_chain(50)
    del entries[19]  # sequence 20
    report = verify_chain(entries, FMT)
    gaps = [f for f in report.findings if f.kind is FindingKind.SEQUENCE_GAP]
    assert len(gaps) == 1
    assert gaps[0].sequence == 20
    assert report.break_sequence == 20


def test_deleted_run_reports_first_missing_number() -> None:
    entries = build_chain(50)
    del entries[19:23]  # sequences 20 to 23
    report = verify_chain(entries, FMT)
    assert report.break_sequence == 20


def test_deleted_first_entry_is_a_gap_at_first_sequence() -> None:
    entries = build_chain(10)
    del entries[0]
    report = verify_chain(entries, FMT)
    assert FindingKind.SEQUENCE_GAP in kinds(report)
    assert report.break_sequence == 1


def test_swapped_content_and_current_hash_is_hash_mismatch_at_k() -> None:
    entries = build_chain(50)
    a, b = entries[19], entries[20]
    for key in ("content", "current_hash"):
        a[key], b[key] = b[key], a[key]
    report = verify_chain(entries, FMT)
    assert not report.ok
    assert report.break_sequence == 20
    assert report.findings[0].kind is FindingKind.HASH_MISMATCH


def test_swapped_whole_entries_under_fixed_sequence_breaks_the_link_at_k() -> None:
    entries = build_chain(50)
    a, b = entries[19], entries[20]
    for key in ("content", "previous_hash", "current_hash"):
        a[key], b[key] = b[key], a[key]
    report = verify_chain(entries, FMT)
    assert report.break_sequence == 20
    assert FindingKind.LINK_MISMATCH in kinds(report)


def test_swapped_list_positions_are_storage_order_only() -> None:
    entries = build_chain(50)
    entries[19], entries[20] = entries[20], entries[19]
    report = verify_chain(entries, FMT)
    assert not report.ok
    assert set(kinds(report)) == {FindingKind.STORAGE_ORDER}
    assert report.break_sequence == 20


def test_edit_and_rehash_is_link_mismatch_at_next_entry() -> None:
    entries = build_chain(50)
    entry = entries[19]
    entry["content"] = "rewritten history"
    entry["current_hash"] = _digest("sha256", entry["content"], entry["previous_hash"])
    report = verify_chain(entries, FMT)
    assert [f.kind for f in report.findings] == [FindingKind.LINK_MISMATCH]
    assert report.findings[0].sequence == 21
    assert report.findings[0].index == 20
    assert report.break_sequence == 21


def test_duplicate_sequence_number() -> None:
    entries = build_chain(30)
    entries[10]["sequence"] = entries[9]["sequence"]
    report = verify_chain(entries, FMT)
    assert FindingKind.SEQUENCE_DUPLICATE in kinds(report)
    assert not report.ok


def test_missing_previous_hash() -> None:
    entries = build_chain(30)
    del entries[5]["previous_hash"]
    report = verify_chain(entries, FMT)
    found = [f for f in report.findings if f.kind is FindingKind.MISSING_FIELD]
    assert len(found) == 1
    assert found[0].index == 5
    assert found[0].sequence == 6
    assert "previous_hash" in found[0].detail


@pytest.mark.parametrize("field", ["sequence", "content", "current_hash"])
def test_every_required_field_is_required(field: str) -> None:
    entries = build_chain(30)
    del entries[5][field]
    report = verify_chain(entries, FMT)
    assert FindingKind.MISSING_FIELD in kinds(report)
    assert not report.ok


def test_entry_that_is_not_a_mapping() -> None:
    entries: list[Any] = list(build_chain(10))
    entries[3] = "not an entry"
    report = verify_chain(entries, FMT)
    assert FindingKind.MISSING_FIELD in kinds(report)


def test_upper_case_hex_is_bad_hash_format() -> None:
    entries = build_chain(30)
    entries[7]["current_hash"] = entries[7]["current_hash"].upper()
    report = verify_chain(entries, FMT)
    assert FindingKind.BAD_HASH_FORMAT in kinds(report)
    assert not report.ok


def test_hash_of_wrong_length_is_bad_hash_format() -> None:
    entries = build_chain(30)
    entries[7]["previous_hash"] = entries[7]["previous_hash"][:-2]
    report = verify_chain(entries, FMT)
    assert FindingKind.BAD_HASH_FORMAT in kinds(report)


def test_non_hex_hash_is_bad_hash_format() -> None:
    entries = build_chain(30)
    entries[7]["current_hash"] = "z" * 64
    assert FindingKind.BAD_HASH_FORMAT in kinds(verify_chain(entries, FMT))


@pytest.mark.parametrize("value", ["12", True, 12.0, None])
def test_sequence_of_wrong_type_is_named(value: object) -> None:
    entries = build_chain(30)
    entries[11]["sequence"] = value
    report = verify_chain(entries, FMT)
    assert FindingKind.MISSING_FIELD in kinds(report)
    assert not report.ok


def test_empty_log_fails() -> None:
    report = verify_chain([], FMT)
    assert not report.ok
    assert kinds(report) == [FindingKind.EMPTY]
    assert report.entries_checked == 0


@pytest.mark.parametrize("algorithm", ["md5", "sha1"])
def test_weak_algorithm_is_refused(algorithm: str) -> None:
    width = len(hashlib.new(algorithm).hexdigest())
    fmt = ChainFormat(algorithm, b"", "hex_text", "0" * width, 1)
    report = verify_chain(build_chain(10, algorithm=algorithm), fmt)
    assert kinds(report) == [FindingKind.WEAK_ALGORITHM]
    assert not report.ok


@pytest.mark.parametrize(
    "fmt",
    [
        ChainFormat(),
        ChainFormat("sha256", None, "hex_text", GENESIS, 1),
        ChainFormat("sha256", b"", None, GENESIS, 1),
        ChainFormat("sha256", b"", "hex_text", None, 1),
        ChainFormat("sha256", b"", "hex_text", GENESIS, None),
        ChainFormat(None, b"", "hex_text", GENESIS, 1),
        ChainFormat("sha256", b"", "base64", GENESIS, 1),
        ChainFormat("sha256", b"", "hex_text", "00", 1),
        ChainFormat("rot13", b"", "hex_text", GENESIS, 1),
    ],
)
def test_incomplete_format_is_undeclared(fmt: ChainFormat) -> None:
    report = verify_chain(build_chain(10), fmt)
    assert kinds(report) == [FindingKind.UNDECLARED_FORMAT]
    assert not report.ok


def test_input_is_not_modified() -> None:
    entries = build_chain(60)
    entries[30]["content"] = "tampered"
    del entries[40]
    entries[5], entries[6] = entries[6], entries[5]
    before = copy.deepcopy(entries)
    verify_chain(entries, FMT)
    assert entries == before


def test_findings_are_in_list_order_with_index_and_sequence() -> None:
    entries = build_chain(30)
    entries[3]["content"] = "a"
    entries[9]["content"] = "b"
    report = verify_chain(entries, FMT)
    mismatches = [f for f in report.findings if f.kind is FindingKind.HASH_MISMATCH]
    assert [(f.index, f.sequence) for f in mismatches] == [(3, 4), (9, 10)]
    assert report.break_sequence == 4


def test_verification_does_not_stop_at_first_finding() -> None:
    entries = build_chain(30)
    entries[3]["content"] = "a"
    entries[25]["content"] = "b"
    report = verify_chain(entries, FMT)
    sequences = {f.sequence for f in report.findings if f.kind is FindingKind.HASH_MISMATCH}
    assert sequences == {4, 26}


def test_chain_restart_reports_link_mismatch() -> None:
    first = build_chain(10)
    second = build_chain(10, first_sequence=11, seed=99)
    report = verify_chain(first + second, FMT)
    assert FindingKind.LINK_MISMATCH in kinds(report)


def _fixture_entries(repo_root: Path) -> Entries:
    path = repo_root / "fixtures" / "ar_012" / "chain.jsonl"
    return [json.loads(line) for line in path.read_text("utf-8").splitlines()]


def test_sha256sum_fixture_verifies(repo_root: Path) -> None:
    entries = _fixture_entries(repo_root)
    assert len(entries) == 5
    report = verify_chain(entries, FMT)
    assert report.ok
    assert report.entries_checked == 5


def test_sha256sum_fixture_with_wrong_joiner_fails_at_first_entry(repo_root: Path) -> None:
    fmt = ChainFormat("sha256", b"\n", "hex_text", GENESIS, 1)
    report = verify_chain(_fixture_entries(repo_root), fmt)
    assert report.findings[0].kind is FindingKind.HASH_MISMATCH
    assert report.break_sequence == 1
    assert report.findings[0].index == 0
