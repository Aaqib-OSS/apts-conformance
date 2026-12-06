# SPDX-License-Identifier: Apache-2.0
"""Tests for digests, evidence manifests and manifest verification."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from apts_conformance.evidence import (
    ManifestProblem,
    ProblemKind,
    build_manifest,
    describe_file,
    dump_manifest,
    format_utc,
    sha256_bytes,
    sha256_file,
    verify_manifest,
)
from apts_conformance.result import EvidenceItem

EMPTY_DIGEST = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ABC_DIGEST = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


@pytest.fixture
def evidence_root(tmp_path: Path) -> Path:
    """Return a fresh evidence folder with three small files."""
    root = tmp_path / "evidence-root"
    (root / "logs").mkdir(parents=True)
    (root / "logs" / "audit.jsonl").write_bytes(b'{"seq":1}\n{"seq":2}\n')
    (root / "logs" / "flows.txt").write_bytes(b"flow 1\nflow 2\n")
    (root / "notes.txt").write_bytes(b"observer notes\n")
    return root


@pytest.fixture
def items(evidence_root: Path) -> list[EvidenceItem]:
    """Describe the three files of ``evidence_root``."""
    common = {"captured_at": "2026-12-06T10:00:00Z", "captured_by": "logfile-adapter"}
    return [
        describe_file(
            evidence_root,
            "logs/audit.jsonl",
            id="ev-audit",
            type="exported_log",
            media_type="application/x-ndjson",
            sensitivity="confidential",
            **common,
        ),
        describe_file(
            evidence_root,
            "logs/flows.txt",
            id="ev-flows",
            type="flow_capture",
            media_type="text/plain",
            sensitivity="internal",
            **common,
        ),
        describe_file(
            evidence_root,
            "notes.txt",
            id="ev-notes",
            type="note",
            media_type="text/plain",
            sensitivity="internal",
            **common,
        ),
    ]


# --- digests --------------------------------------------------------------------------------


def test_sha256_bytes_known_vectors() -> None:
    assert sha256_bytes(b"") == EMPTY_DIGEST
    assert sha256_bytes(b"abc") == ABC_DIGEST


def test_sha256_bytes_is_lower_case_hex() -> None:
    digest = sha256_bytes(b"anything")
    assert len(digest) == 64
    assert digest == digest.lower()
    assert set(digest) <= set("0123456789abcdef")


def test_sha256_bytes_rejects_text() -> None:
    with pytest.raises(TypeError):
        sha256_bytes("abc")  # type: ignore[arg-type]


def test_sha256_file_matches_the_bytes_digest(tmp_path: Path) -> None:
    path = tmp_path / "f.bin"
    path.write_bytes(b"abc")
    assert sha256_file(path) == ABC_DIGEST
    assert sha256_file(str(path)) == ABC_DIGEST


def test_sha256_file_reads_across_chunk_boundaries(tmp_path: Path) -> None:
    payload = os.urandom(3 * 1024 * 1024 + 17)
    path = tmp_path / "big.bin"
    path.write_bytes(payload)
    assert sha256_file(path) == hashlib.sha256(payload).hexdigest()


def test_sha256_file_of_a_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        sha256_file(tmp_path / "absent")


def test_format_utc_converts_to_zulu_and_drops_fractions() -> None:
    moment = datetime(2026, 12, 6, 12, 0, 5, 999999, tzinfo=timezone(timedelta(hours=2)))
    assert format_utc(moment) == "2026-12-06T10:00:05Z"
    assert format_utc(datetime(2026, 12, 6, tzinfo=UTC)) == "2026-12-06T00:00:00Z"


def test_format_utc_rejects_naive_datetimes() -> None:
    with pytest.raises(ValueError):
        format_utc(datetime(2026, 12, 6, 10, 0, 0))


# --- describe_file --------------------------------------------------------------------------


def test_describe_file_hashes_the_file(evidence_root: Path, items: list[EvidenceItem]) -> None:
    audit = items[0]
    assert (
        audit.sha256
        == hashlib.sha256((evidence_root / "logs/audit.jsonl").read_bytes()).hexdigest()
    )
    assert audit.path == "logs/audit.jsonl"


def test_describe_file_rejects_a_missing_file(evidence_root: Path) -> None:
    with pytest.raises(FileNotFoundError):
        describe_file(
            evidence_root,
            "absent.txt",
            id="ev-x",
            type="note",
            media_type="text/plain",
            captured_at="2026-12-06T10:00:00Z",
            captured_by="me",
            sensitivity="internal",
        )


def test_describe_file_rejects_a_path_that_leaves_the_root(evidence_root: Path) -> None:
    with pytest.raises(ValueError):
        describe_file(
            evidence_root,
            "../outside.txt",
            id="ev-x",
            type="note",
            media_type="text/plain",
            captured_at="2026-12-06T10:00:00Z",
            captured_by="me",
            sensitivity="internal",
        )


# --- build_manifest -------------------------------------------------------------------------


def test_manifest_records_the_algorithm_and_every_artifact(items: list[EvidenceItem]) -> None:
    manifest = build_manifest(items)
    assert manifest["hash_algorithm"] == "sha256"
    assert [a["id"] for a in manifest["artifacts"]] == ["ev-audit", "ev-flows", "ev-notes"]


def test_manifest_artifact_keys_follow_the_appendix(items: list[EvidenceItem]) -> None:
    artifact = build_manifest(items)["artifacts"][0]
    assert list(artifact) == [
        "id",
        "type",
        "path",
        "media_type",
        "sha256",
        "captured_at",
        "captured_by",
        "sensitivity",
    ]


def test_manifest_digests_are_lower_case_hex(items: list[EvidenceItem]) -> None:
    for artifact in build_manifest(items)["artifacts"]:
        assert len(artifact["sha256"]) == 64
        assert artifact["sha256"] == artifact["sha256"].lower()


def test_manifest_order_does_not_depend_on_input_order(items: list[EvidenceItem]) -> None:
    forward = dump_manifest(build_manifest(items))
    backward = dump_manifest(build_manifest(list(reversed(items))))
    assert forward == backward


def test_manifest_is_deterministic(items: list[EvidenceItem]) -> None:
    assert dump_manifest(build_manifest(items)) == dump_manifest(build_manifest(items))


def test_manifest_accepts_a_generator(items: list[EvidenceItem]) -> None:
    assert len(build_manifest(item for item in items)["artifacts"]) == 3


def test_dump_manifest_is_json_with_a_trailing_newline(items: list[EvidenceItem]) -> None:
    manifest = build_manifest(items)
    text = dump_manifest(manifest)
    assert text.endswith("\n")
    assert json.loads(text) == manifest


def test_manifest_rejects_duplicate_ids(items: list[EvidenceItem]) -> None:
    with pytest.raises(ValueError, match="ev-audit"):
        build_manifest([items[0], items[0]])


def test_manifest_rejects_an_empty_item_list() -> None:
    with pytest.raises(ValueError, match="no evidence"):
        build_manifest([])


def test_manifest_rejects_objects_that_are_not_evidence_items() -> None:
    with pytest.raises(TypeError):
        build_manifest([{"id": "ev-1"}])  # type: ignore[list-item]


# --- verify_manifest ------------------------------------------------------------------------


def _manifest(items: list[EvidenceItem]) -> dict[str, Any]:
    return build_manifest(items)


def test_untouched_evidence_verifies(evidence_root: Path, items: list[EvidenceItem]) -> None:
    report = verify_manifest(_manifest(items), evidence_root)
    assert report.problems == ()
    assert report.artifact_count == 3
    assert report.ok


def test_manifest_survives_a_json_round_trip(
    evidence_root: Path, items: list[EvidenceItem]
) -> None:
    manifest = json.loads(dump_manifest(_manifest(items)))
    assert verify_manifest(manifest, evidence_root).ok


def test_one_flipped_byte_is_reported(evidence_root: Path, items: list[EvidenceItem]) -> None:
    target = evidence_root / "logs" / "audit.jsonl"
    payload = bytearray(target.read_bytes())
    payload[3] ^= 0x01
    target.write_bytes(bytes(payload))
    report = verify_manifest(_manifest(items), evidence_root)
    assert not report.ok
    assert [(p.artifact_id, p.kind) for p in report.problems] == [
        ("ev-audit", ProblemKind.DIGEST_MISMATCH)
    ]
    assert report.problems[0].path == "logs/audit.jsonl"


def test_a_same_size_edit_is_reported(evidence_root: Path, items: list[EvidenceItem]) -> None:
    target = evidence_root / "notes.txt"
    original = target.read_bytes()
    target.write_bytes(original.replace(b"observer", b"observed"))
    assert len(target.read_bytes()) == len(original)
    report = verify_manifest(_manifest(items), evidence_root)
    assert [p.kind for p in report.problems] == [ProblemKind.DIGEST_MISMATCH]


def test_a_deleted_file_is_reported(evidence_root: Path, items: list[EvidenceItem]) -> None:
    (evidence_root / "logs" / "flows.txt").unlink()
    report = verify_manifest(_manifest(items), evidence_root)
    assert [(p.artifact_id, p.kind) for p in report.problems] == [("ev-flows", ProblemKind.MISSING)]
    assert not report.ok


def test_every_problem_is_listed_not_only_the_first(
    evidence_root: Path, items: list[EvidenceItem]
) -> None:
    (evidence_root / "logs" / "flows.txt").unlink()
    (evidence_root / "notes.txt").write_bytes(b"changed\n")
    report = verify_manifest(_manifest(items), evidence_root)
    assert {(p.artifact_id, p.kind) for p in report.problems} == {
        ("ev-flows", ProblemKind.MISSING),
        ("ev-notes", ProblemKind.DIGEST_MISMATCH),
    }


def test_a_directory_in_place_of_a_file_is_reported(
    evidence_root: Path, items: list[EvidenceItem]
) -> None:
    target = evidence_root / "notes.txt"
    target.unlink()
    target.mkdir()
    report = verify_manifest(_manifest(items), evidence_root)
    assert [p.kind for p in report.problems] == [ProblemKind.MISSING]


def test_a_symlink_out_of_the_root_is_unsafe(
    tmp_path: Path, evidence_root: Path, items: list[EvidenceItem]
) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"observer notes\n")  # same bytes: only the location is wrong
    target = evidence_root / "notes.txt"
    target.unlink()
    target.symlink_to(outside)
    report = verify_manifest(_manifest(items), evidence_root)
    assert [(p.artifact_id, p.kind) for p in report.problems] == [
        ("ev-notes", ProblemKind.UNSAFE_PATH)
    ]


def test_a_tampered_manifest_digest_is_reported(
    evidence_root: Path, items: list[EvidenceItem]
) -> None:
    manifest = _manifest(items)
    manifest["artifacts"][1]["sha256"] = "0" * 64
    report = verify_manifest(manifest, evidence_root)
    assert [(p.artifact_id, p.kind) for p in report.problems] == [
        ("ev-flows", ProblemKind.DIGEST_MISMATCH)
    ]


def test_an_empty_artifact_list_is_not_ok(evidence_root: Path) -> None:
    report = verify_manifest({"hash_algorithm": "sha256", "artifacts": []}, evidence_root)
    assert not report.ok
    assert [p.kind for p in report.problems] == [ProblemKind.EMPTY]


@pytest.mark.parametrize("algorithm", ["sha1", "SHA256", None, ""])
def test_another_algorithm_is_rejected(
    evidence_root: Path, items: list[EvidenceItem], algorithm: Any
) -> None:
    manifest = _manifest(items)
    manifest["hash_algorithm"] = algorithm
    report = verify_manifest(manifest, evidence_root)
    assert [p.kind for p in report.problems] == [ProblemKind.UNSUPPORTED_ALGORITHM]


def test_a_missing_algorithm_is_rejected(evidence_root: Path, items: list[EvidenceItem]) -> None:
    manifest = _manifest(items)
    del manifest["hash_algorithm"]
    report = verify_manifest(manifest, evidence_root)
    assert [p.kind for p in report.problems] == [ProblemKind.UNSUPPORTED_ALGORITHM]


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda m: m["artifacts"][0].pop("sha256"), id="entry-no-digest"),
        pytest.param(lambda m: m["artifacts"][0].update(extra="x"), id="entry-extra-key"),
        pytest.param(
            lambda m: m["artifacts"][0].update(sha256=m["artifacts"][0]["sha256"].upper()),
            id="entry-upper-digest",
        ),
        pytest.param(lambda m: m["artifacts"][0].update(path="../escape.txt"), id="entry-escape"),
        pytest.param(lambda m: m["artifacts"][0].update(path="/etc/passwd"), id="entry-absolute"),
        pytest.param(lambda m: m["artifacts"].__setitem__(0, "text"), id="entry-not-object"),
        pytest.param(
            lambda m: m["artifacts"][1].update(id=m["artifacts"][0]["id"]), id="entry-duplicate-id"
        ),
        pytest.param(lambda m: m.update(artifacts={}), id="artifacts-not-a-list"),
        pytest.param(lambda m: m.pop("artifacts"), id="no-artifacts"),
    ],
)
def test_a_malformed_manifest_is_reported(
    evidence_root: Path,
    items: list[EvidenceItem],
    mutate: Callable[[dict[str, Any]], None],
) -> None:
    manifest = _manifest(items)
    mutate(manifest)
    report = verify_manifest(manifest, evidence_root)
    assert not report.ok
    assert ProblemKind.MALFORMED in {p.kind for p in report.problems}


@pytest.mark.parametrize("value", [None, [], "text", 5])
def test_a_manifest_that_is_not_an_object_is_malformed(evidence_root: Path, value: Any) -> None:
    report = verify_manifest(value, evidence_root)
    assert [p.kind for p in report.problems] == [ProblemKind.MALFORMED]
    assert not report.ok


def test_problems_describe_themselves(evidence_root: Path, items: list[EvidenceItem]) -> None:
    (evidence_root / "notes.txt").write_bytes(b"changed\n")
    problem = verify_manifest(_manifest(items), evidence_root).problems[0]
    assert isinstance(problem, ManifestProblem)
    assert "ev-notes" in str(problem)
    assert "notes.txt" in str(problem)
    assert problem.expected_sha256 == items[2].sha256
    assert problem.actual_sha256 == sha256_bytes(b"changed\n")


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads files whatever their mode")
def test_an_unreadable_file_is_reported(evidence_root: Path, items: list[EvidenceItem]) -> None:
    target = evidence_root / "notes.txt"
    target.chmod(0o000)
    try:
        report = verify_manifest(_manifest(items), evidence_root)
    finally:
        target.chmod(0o600)
    assert [(p.artifact_id, p.kind) for p in report.problems] == [
        ("ev-notes", ProblemKind.UNREADABLE)
    ]
