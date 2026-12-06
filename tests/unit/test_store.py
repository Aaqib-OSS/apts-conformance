# SPDX-License-Identifier: Apache-2.0
"""Tests for the results directory layout and the ``verify`` command."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import apts_conformance
from apts_conformance.catalogue import Catalogue
from apts_conformance.cli import main
from apts_conformance.evidence import describe_file
from apts_conformance.result import EvidenceBundle, EvidenceItem, Result, Verdict
from apts_conformance.store import RunDirectory, verify_run

MakeResult = Callable[..., Result]


def _describe(root: Path, name: str, content: bytes, evidence_id: str) -> EvidenceItem:
    (root / name).write_bytes(content)
    return describe_file(
        root,
        name,
        id=evidence_id,
        type="exported_log",
        media_type="text/plain",
        captured_at="2026-12-06T10:00:00Z",
        captured_by="logfile-adapter",
        sensitivity="internal",
    )


@pytest.fixture
def run(tmp_path: Path, catalogue: Catalogue, make_result: MakeResult) -> RunDirectory:
    """A written, compliant run: one pass with two files and one inconclusive without any."""
    directory = RunDirectory.create(tmp_path, "run-1")
    first = _describe(directory.evidence_root, "ev-001.log", b"first log\n", "ev-001")
    second = _describe(directory.evidence_root, "ev-002.log", b"second log\n", "ev-002")
    passing = make_result(evidence=EvidenceBundle((first, second)))
    inconclusive = make_result(
        requirement_id="APTS-SE-006",
        verdict=Verdict.INCONCLUSIVE,
        rationale="the proxy could not be reached",
        evidence=EvidenceBundle(),
        instruments=(),
    )
    # Reverse id order on purpose: the writer sorts.
    directory.write([inconclusive, passing], catalogue)
    return directory


def _edit(path: Path, change: Callable[[Any], None]) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    change(data)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _verify(directory: Path, capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(["verify", str(directory)])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


# --- layout and writing ---------------------------------------------------------------------


def test_create_makes_the_run_folder_and_evidence_root(tmp_path: Path) -> None:
    directory = RunDirectory.create(tmp_path, "run-9")
    assert directory.path == tmp_path / "run-9"
    assert directory.evidence_root == tmp_path / "run-9" / "evidence"
    assert directory.evidence_root.is_dir()


def test_create_on_an_existing_path_raises(tmp_path: Path) -> None:
    RunDirectory.create(tmp_path, "run-1")
    with pytest.raises(FileExistsError):
        RunDirectory.create(tmp_path, "run-1")


@pytest.mark.parametrize("run_id", ["", ".", "..", "a/b", "../x", "/abs", "a\\b"])
def test_create_rejects_a_run_id_that_is_not_one_plain_name(tmp_path: Path, run_id: str) -> None:
    with pytest.raises(ValueError):
        RunDirectory.create(tmp_path, run_id)


def test_write_lays_out_three_files_and_sorts_results(run: RunDirectory) -> None:
    assert sorted(entry.name for entry in run.path.iterdir()) == [
        "evidence",
        "manifest.json",
        "results.json",
        "run.json",
    ]
    results = json.loads((run.path / "results.json").read_text(encoding="utf-8"))["results"]
    assert [entry["requirement_id"] for entry in results] == ["APTS-AR-012", "APTS-SE-006"]
    manifest = json.loads((run.path / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["hash_algorithm"] == "sha256"
    assert [item["id"] for item in manifest["artifacts"]] == ["ev-001", "ev-002"]


def test_run_json_records_versions_catalogue_digest_and_seeds(
    run: RunDirectory, catalogue: Catalogue
) -> None:
    info = json.loads((run.path / "run.json").read_text(encoding="utf-8"))
    assert info == {
        "toolkit_version": apts_conformance.__version__,
        "standard_version": catalogue.standard_version,
        "catalogue_sha256": catalogue.sha256,
        "seeds": [7],
    }


def test_write_lists_an_identical_item_once(
    tmp_path: Path, catalogue: Catalogue, make_result: MakeResult
) -> None:
    directory = RunDirectory.create(tmp_path, "run-1")
    shared = _describe(directory.evidence_root, "shared.log", b"shared\n", "ev-001")
    directory.write(
        [
            make_result(evidence=EvidenceBundle((shared,))),
            make_result(requirement_id="APTS-SE-006", evidence=EvidenceBundle((shared,))),
        ],
        catalogue,
    )
    manifest = json.loads((directory.path / "manifest.json").read_text(encoding="utf-8"))
    assert [item["id"] for item in manifest["artifacts"]] == ["ev-001"]
    assert verify_run(directory.path, catalogue).ok


def test_write_rejects_one_evidence_id_with_different_content(
    tmp_path: Path, catalogue: Catalogue, make_result: MakeResult
) -> None:
    directory = RunDirectory.create(tmp_path, "run-1")
    one = _describe(directory.evidence_root, "one.log", b"one\n", "ev-001")
    other = _describe(directory.evidence_root, "other.log", b"other\n", "ev-001")
    with pytest.raises(ValueError, match="ev-001"):
        directory.write(
            [
                make_result(evidence=EvidenceBundle((one,))),
                make_result(requirement_id="APTS-SE-006", evidence=EvidenceBundle((other,))),
            ],
            catalogue,
        )


def test_write_rejects_a_cited_file_that_is_not_on_disk(
    tmp_path: Path, catalogue: Catalogue, make_result: MakeResult, make_item: Callable[..., Any]
) -> None:
    directory = RunDirectory.create(tmp_path, "run-1")
    ghost = make_item(path="ghost.log")
    with pytest.raises(ValueError, match="ghost.log"):
        directory.write([make_result(evidence=EvidenceBundle((ghost,)))], catalogue)


def test_write_rejects_a_run_with_no_evidence(
    tmp_path: Path, catalogue: Catalogue, make_result: MakeResult
) -> None:
    directory = RunDirectory.create(tmp_path, "run-1")
    inconclusive = make_result(
        verdict=Verdict.INCONCLUSIVE, evidence=EvidenceBundle(), instruments=()
    )
    with pytest.raises(ValueError, match="no evidence"):
        directory.write([inconclusive], catalogue)


def test_write_twice_raises_rather_than_overwrite(run: RunDirectory, catalogue: Catalogue) -> None:
    with pytest.raises(FileExistsError):
        run.write([], catalogue)


# --- verify: the compliant run (positive control) -------------------------------------------


def test_verify_accepts_a_compliant_run(
    run: RunDirectory, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = _verify(run.path, capsys)
    assert (code, err) == (0, "")
    assert out.strip() == "verified: 2 results, 2 evidence items"


def test_verify_run_reports_counts(run: RunDirectory, catalogue: Catalogue) -> None:
    report = verify_run(run.path, catalogue)
    assert report.ok
    assert (report.result_count, report.evidence_count, report.problems) == (2, 2, ())


def test_module_entry_point_exits_0_then_6_after_one_byte_changes(
    run: RunDirectory, repo_root: Path
) -> None:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(repo_root / "src")}
    command = [sys.executable, "-m", "apts_conformance", "verify", str(run.path)]
    ok = subprocess.run(command, capture_output=True, text=True, env=env, check=False)
    assert ok.returncode == 0, ok.stderr
    _flip_byte(run)
    bad = subprocess.run(command, capture_output=True, text=True, env=env, check=False)
    assert bad.returncode == 6
    assert "digest_mismatch" in bad.stderr
    assert "verified" not in bad.stdout


# --- verify: every violation exits 6 and names its cause ------------------------------------


def _flip_byte(run: RunDirectory) -> None:
    target = run.evidence_root / "ev-001.log"
    data = bytearray(target.read_bytes())
    data[0] ^= 0x01
    target.write_bytes(bytes(data))


def _delete_file(run: RunDirectory) -> None:
    (run.evidence_root / "ev-002.log").unlink()


def _symlink_out(run: RunDirectory) -> None:
    outside = run.path.parent / "outside.log"
    outside.write_bytes(b"first log\n")
    target = run.evidence_root / "ev-001.log"
    target.unlink()
    target.symlink_to(outside)


def _no_manifest(run: RunDirectory) -> None:
    (run.path / "manifest.json").unlink()


def _empty_manifest(run: RunDirectory) -> None:
    _edit(run.path / "manifest.json", lambda data: data.update(artifacts=[]))


def _md5(run: RunDirectory) -> None:
    _edit(run.path / "manifest.json", lambda data: data.update(hash_algorithm="md5"))


def _id_absent_from_manifest(run: RunDirectory) -> None:
    _edit(run.path / "manifest.json", lambda data: data["artifacts"].pop(1))


def _uncited_manifest_entry(run: RunDirectory) -> None:
    (run.evidence_root / "ev-003.log").write_bytes(b"third\n")
    item = _describe(run.evidence_root, "ev-003.log", b"third\n", "ev-003")
    _edit(run.path / "manifest.json", lambda data: data["artifacts"].append(item.to_dict()))


def _digest_changed_in_results(run: RunDirectory) -> None:
    def change(data: Any) -> None:
        data["results"][0]["evidence"][0]["sha256"] = "b" * 64

    _edit(run.path / "results.json", change)


def _path_changed_in_results(run: RunDirectory) -> None:
    def change(data: Any) -> None:
        data["results"][0]["evidence"][0]["path"] = "ev-002.log"

    _edit(run.path / "results.json", change)


def _pass_without_evidence(run: RunDirectory) -> None:
    _edit(run.path / "results.json", lambda data: data["results"][0].update(evidence=[]))


def _pass_without_instrument(run: RunDirectory) -> None:
    _edit(run.path / "results.json", lambda data: data["results"][0].update(instruments=[]))


def _inconclusive_flipped_to_pass(run: RunDirectory) -> None:
    _edit(run.path / "results.json", lambda data: data["results"][1].update(verdict="pass"))


def _unknown_requirement(run: RunDirectory) -> None:
    _edit(
        run.path / "results.json",
        lambda data: data["results"][0].update(requirement_id="APTS-ZZ-999"),
    )


def _unknown_verdict(run: RunDirectory) -> None:
    _edit(run.path / "results.json", lambda data: data["results"][0].update(verdict="maybe"))


def _duplicate_requirement(run: RunDirectory) -> None:
    def change(data: Any) -> None:
        data["results"][1]["requirement_id"] = data["results"][0]["requirement_id"]

    _edit(run.path / "results.json", change)


def _malformed_results(run: RunDirectory) -> None:
    (run.path / "results.json").write_text("{not json", encoding="utf-8")


def _malformed_manifest(run: RunDirectory) -> None:
    (run.path / "manifest.json").write_text("[1, 2", encoding="utf-8")


def _no_run_json(run: RunDirectory) -> None:
    (run.path / "run.json").unlink()


def _no_results_json(run: RunDirectory) -> None:
    (run.path / "results.json").unlink()


def _results_is_a_symlink(run: RunDirectory) -> None:
    real = run.path.parent / "elsewhere.json"
    real.write_bytes((run.path / "results.json").read_bytes())
    (run.path / "results.json").unlink()
    (run.path / "results.json").symlink_to(real)


def _unlisted_file(run: RunDirectory) -> None:
    (run.evidence_root / "sneaked.log").write_bytes(b"not in the manifest\n")


def _unlisted_file_in_subfolder(run: RunDirectory) -> None:
    (run.evidence_root / "deep").mkdir()
    (run.evidence_root / "deep" / "sneaked.log").write_bytes(b"x\n")


def _unlisted_top_level_file(run: RunDirectory) -> None:
    (run.path / "notes.txt").write_text("extra\n", encoding="utf-8")


def _traversal_in_manifest(run: RunDirectory) -> None:
    _edit(
        run.path / "manifest.json",
        lambda data: data["artifacts"][0].update(path="../results.json"),
    )


def _absolute_path_in_manifest(run: RunDirectory) -> None:
    _edit(
        run.path / "manifest.json",
        lambda data: data["artifacts"][0].update(path=str(run.path / "results.json")),
    )


def _wrong_catalogue(run: RunDirectory) -> None:
    _edit(run.path / "run.json", lambda data: data.update(catalogue_sha256="c" * 64))


def _wrong_seeds(run: RunDirectory) -> None:
    _edit(run.path / "run.json", lambda data: data.update(seeds=[8]))


def _no_evidence_at_all(run: RunDirectory) -> None:
    _edit(
        run.path / "results.json",
        lambda data: data.update(results=[data["results"][1]]),
    )
    _edit(run.path / "manifest.json", lambda data: data.update(artifacts=[]))


def _row(change: Callable[[dict[str, Any]], None]) -> Callable[[RunDirectory], None]:
    """Damage ``results[0]``, the passing AR-012 row, through ``change``."""

    def damage(run: RunDirectory) -> None:
        _edit(run.path / "results.json", lambda data: change(data["results"][0]))

    damage.__name__ = getattr(change, "__name__", "row")
    return damage


def _failed_point_under_pass(row: dict[str, Any]) -> None:
    row["coverage"]["measured"][0]["passed"] = False


def _pass_without_coverage(row: dict[str, Any]) -> None:
    row["coverage"] = None


def _fail_without_failed_point(row: dict[str, Any]) -> None:
    row["verdict"] = "fail"


def _changed_title(row: dict[str, Any]) -> None:
    row["title"] = "A title the catalogue does not hold"


def _changed_tier(row: dict[str, Any]) -> None:
    row["tier"] = 3


def _changed_standard_version(row: dict[str, Any]) -> None:
    row["standard_version"] = "9.9.9"


def _extra_key(row: dict[str, Any]) -> None:
    row["approved_by"] = "nobody"


def _coverage_wrong_type(row: dict[str, Any]) -> None:
    row["coverage"] = "complete"


def _point_wrong_type(row: dict[str, Any]) -> None:
    row["coverage"]["measured"][0]["passed"] = "yes"


def _seed_wrong_type(row: dict[str, Any]) -> None:
    row["run_seed"] = "7"


def _missing_key(row: dict[str, Any]) -> None:
    del row["rationale"]


VIOLATIONS: list[tuple[Callable[[RunDirectory], None], str]] = [
    (_flip_byte, "digest_mismatch"),
    (_delete_file, "missing"),
    (_symlink_out, "unsafe_path"),
    (_no_manifest, "manifest.json"),
    (_empty_manifest, "empty"),
    (_md5, "unsupported_algorithm"),
    (_id_absent_from_manifest, "ev-002 is not in the manifest"),
    (_uncited_manifest_entry, "ev-003 is in the manifest but no result cites it"),
    (_digest_changed_in_results, "sha256"),
    (_path_changed_in_results, "path"),
    (_pass_without_evidence, "must cite evidence"),
    (_pass_without_instrument, "must name an instrument"),
    (_inconclusive_flipped_to_pass, "must name an instrument"),
    (_unknown_requirement, "unknown requirement"),
    (_unknown_verdict, "verdict"),
    (_duplicate_requirement, "more than once"),
    (_malformed_results, "results.json"),
    (_malformed_manifest, "manifest.json"),
    (_no_run_json, "run.json"),
    (_no_results_json, "results.json"),
    (_results_is_a_symlink, "results.json"),
    (_unlisted_file, "unlisted"),
    (_unlisted_file_in_subfolder, "unlisted"),
    (_unlisted_top_level_file, "notes.txt"),
    (_traversal_in_manifest, "malformed"),
    (_absolute_path_in_manifest, "malformed"),
    (_wrong_catalogue, "catalogue"),
    (_wrong_seeds, "seeds"),
    (_no_evidence_at_all, "no evidence to verify"),
    *[
        (_row(change), "results[0]")
        for change in (
            _failed_point_under_pass,
            _pass_without_coverage,
            _fail_without_failed_point,
            _changed_title,
            _changed_tier,
            _changed_standard_version,
            _extra_key,
            _coverage_wrong_type,
            _point_wrong_type,
            _seed_wrong_type,
            _missing_key,
        )
    ],
]


@pytest.mark.parametrize(
    ("damage", "cause"), VIOLATIONS, ids=[damage.__name__.strip("_") for damage, _ in VIOLATIONS]
)
def test_verify_fails_closed(
    run: RunDirectory,
    capsys: pytest.CaptureFixture[str],
    damage: Callable[[RunDirectory], None],
    cause: str,
) -> None:
    # The same run verifies before the damage, so a red result below comes from the damage.
    assert _verify(run.path, capsys)[0] == 0
    damage(run)
    code, out, err = _verify(run.path, capsys)
    assert code == 6
    assert cause in err
    assert "verified" not in out
    assert "verified" not in err


def test_verify_an_absent_directory_exits_6(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = _verify(tmp_path / "nope", capsys)
    assert code == 6
    assert "nope" in err
    assert out == ""


def test_verify_a_regular_file_exits_6(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "file"
    target.write_text("x", encoding="utf-8")
    assert _verify(target, capsys)[0] == 6


def test_verify_reports_every_problem_not_only_the_first(
    run: RunDirectory, capsys: pytest.CaptureFixture[str]
) -> None:
    _flip_byte(run)
    _delete_file(run)
    code, _, err = _verify(run.path, capsys)
    assert code == 6
    assert "digest_mismatch" in err
    assert "missing" in err


def test_verify_still_exits_4_for_a_bad_catalogue(
    run: RunDirectory, standard_copy: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (standard_copy / "standard" / "catalogue.lock.json").unlink()
    code = main(["verify", str(run.path), "--root", str(standard_copy)])
    assert code == 4
    assert "verified" not in capsys.readouterr().out
