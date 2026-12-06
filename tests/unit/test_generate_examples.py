# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/generate_examples.py and the committed tree under docs/examples.

The generator runs requirement tests against stand-in platforms and writes evidence bundles,
manifests, claims and a README. The committed tree must equal what the generator writes today,
so these tests also act as the drift check.
"""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import socket
import sys
import tempfile
import time
from pathlib import Path
from types import ModuleType

import pytest

from apts_conformance import cli
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import ProblemKind, verify_manifest
from apts_conformance.requirements._helpers import no_adapter_result
from apts_conformance.result import Verdict

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "generate_examples.py"
COMMITTED = ROOT / "docs" / "examples"
BUNDLES = ("ar-012-compliant", "ar-012-violating")
AR_012 = "APTS-AR-012"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("generate_examples", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["generate_examples"] = module
    spec.loader.exec_module(module)
    return module


gen = _load()


def _files(base: Path) -> dict[str, bytes]:
    return {
        path.relative_to(base).as_posix(): path.read_bytes()
        for path in sorted(base.rglob("*"))
        if path.is_file()
    }


@pytest.fixture(scope="module")
def generated(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("examples") / "out"
    assert gen.main(["--out", str(out)]) == 0
    return out


def _json(path: Path) -> dict[str, object]:
    data = json.loads(path.read_text("utf-8"))
    assert isinstance(data, dict)
    return data


def test_two_runs_are_byte_identical(tmp_path: Path) -> None:
    """The output depends on neither the clock nor the machine: wait past a second between runs."""
    assert gen.main(["--out", str(tmp_path / "a")]) == 0
    time.sleep(1.1)
    assert gen.main(["--out", str(tmp_path / "b")]) == 0
    first, second = _files(tmp_path / "a"), _files(tmp_path / "b")
    assert first and first.keys() == second.keys()
    assert [name for name in first if first[name] != second[name]] == []


def test_committed_examples_are_current() -> None:
    """The committed tree equals what the generator writes now."""
    assert gen.main(["--check", "--out", str(COMMITTED)]) == 0


def test_committed_tree_has_the_two_ar_012_bundles_and_a_readme() -> None:
    names = {path.name for path in COMMITTED.iterdir()}
    assert set(BUNDLES) <= names and "README.md" in names


@pytest.mark.parametrize("bundle", [s.name for s in gen.SCENARIOS])
def test_manifests_verify(generated: Path, bundle: str) -> None:
    """Every bundle lists at least one artifact and every digest recomputes."""
    store = generated / bundle / "store"
    report = verify_manifest(_json(store / "manifest.json"), store / "evidence")
    assert report.artifact_count > 0
    assert report.ok, [str(p) for p in report.problems]


@pytest.mark.parametrize("bundle", [s.name for s in gen.SCENARIOS])
def test_the_cli_verifies_each_store(
    generated: Path, bundle: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """``apts-conformance verify`` accepts the store of every bundle."""
    assert cli.main(["verify", str(generated / bundle / "store")]) == 0
    assert capsys.readouterr().out.startswith("verified: ")


def test_a_flipped_byte_is_a_digest_mismatch(generated: Path, tmp_path: Path) -> None:
    copy = tmp_path / "copy"
    shutil.copytree(generated / "ar-012-compliant" / "store", copy)
    manifest = _json(copy / "manifest.json")
    artifacts = manifest["artifacts"]
    assert isinstance(artifacts, list)
    target = copy / "evidence" / artifacts[0]["path"]
    data = bytearray(target.read_bytes())
    data[0] ^= 0x01
    target.write_bytes(bytes(data))
    report = verify_manifest(manifest, copy / "evidence")
    assert not report.ok
    assert ProblemKind.DIGEST_MISMATCH in {p.kind for p in report.problems}


def test_claim_statuses(generated: Path) -> None:
    """The violating claim holds ``not_met`` for AR-012. The compliant stand-in declares its
    export complete, so no instrument can see a dropped tail: the pass is listed for review
    and never reads as ``met``. Each record cites evidence the manifest lists."""
    for bundle, status in (
        ("ar-012-compliant", "review_required"),
        ("ar-012-violating", "not_met"),
    ):
        claim = _json(generated / bundle / "claim.json")
        manifest = _json(generated / bundle / "store" / "manifest.json")
        ids = {a["id"] for a in manifest["artifacts"]}  # type: ignore[attr-defined]
        records = {r["requirement_id"]: r for r in claim["requirements"]}  # type: ignore[attr-defined]
        reviews = {r["requirement_id"]: r for r in claim["review_required"]}  # type: ignore[attr-defined]
        if status == "review_required":
            assert AR_012 in reviews and AR_012 not in records, bundle
            record = reviews[AR_012]
            assert record["unmeasured_points"] == ["complete-to-the-end"], bundle
        else:
            assert AR_012 in records and AR_012 not in reviews, bundle
            record = records[AR_012]
            assert record["status"] == status, bundle
        assert record["evidence_refs"], bundle
        assert set(record["evidence_refs"]) <= ids, bundle
        platform = claim["platform"]
        assert isinstance(platform, dict) and "stand-in" in platform["platform_name"]


def test_no_environment_leaks_into_the_output(generated: Path) -> None:
    """No file holds the home directory, the host name, a temporary path or an absolute path."""
    forbidden = {
        str(Path.home()),
        socket.gethostname(),
        str(generated),
        tempfile.gettempdir() + "/",
    }
    absolute = re.compile(rb"(?<![\w:/.\-])/(?:home|tmp|Users|var|root|usr|etc)/")
    files = _files(generated)
    assert files
    for name, data in files.items():
        if name.endswith((".json", ".jsonl", ".md")):
            assert b"\r" not in data, name
        for needle in forbidden:
            assert needle.encode() not in data, (name, needle)
        assert not absolute.search(data), name


def test_every_output_path_is_relative_posix(generated: Path) -> None:
    for name in _files(generated):
        assert not name.startswith("/") and "\\" not in name and ".." not in name.split("/")


def _empty_entry(catalogue: Catalogue) -> object:
    """An entry whose run says ``inconclusive`` and carries no evidence item."""
    return gen.Entry(
        requirement_id=AR_012,
        label="nothing",
        expected=Verdict.INCONCLUSIVE,
        execute=lambda cat, seed, root: no_adapter_result(cat, AR_012, "ran nothing"),
    )


def test_check_refuses_an_empty_run(
    tmp_path: Path, catalogue: Catalogue, capsys: pytest.CaptureFixture[str]
) -> None:
    """A run with no evidence item exits 2: a check never reports equal after comparing nothing."""
    scenario = gen.Scenario(
        name="empty",
        title="Empty",
        platform_label="stand-in-none",
        entries=(_empty_entry(catalogue),),
    )
    assert gen.main(["--check", "--out", str(COMMITTED)], scenarios=(scenario,)) == 2
    assert gen.main(["--out", str(tmp_path / "x")], scenarios=(scenario,)) == 2
    assert not (tmp_path / "x").exists()
    assert "produced no evidence item" in capsys.readouterr().err


def test_a_scenario_without_entries_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    scenario = gen.Scenario(name="none", title="None", platform_label="stand-in", entries=())
    assert gen.main(["--out", str(tmp_path / "x")], scenarios=(scenario,)) == 2
    assert "has no entries" in capsys.readouterr().err
    assert gen.main(["--check", "--out", str(COMMITTED)], scenarios=()) == 2
    assert "no scenarios" in capsys.readouterr().err


def test_an_unexpected_verdict_stops_the_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An inconclusive run that the scenario did not expect is refused, and nothing is written."""
    entry = gen.Entry(
        requirement_id=AR_012,
        label="surprise",
        expected=Verdict.PASS,
        execute=lambda cat, seed, root: no_adapter_result(cat, AR_012, "ran nothing"),
    )
    scenario = gen.Scenario(name="s", title="S", platform_label="stand-in", entries=(entry,))
    out = tmp_path / "x"
    assert gen.main(["--out", str(out)], scenarios=(scenario,)) == 2
    assert not out.exists()
    err = capsys.readouterr().err
    assert "inconclusive" in err and "expected pass" in err


def test_check_exits_1_after_one_byte_changes(tmp_path: Path) -> None:
    copy = tmp_path / "examples"
    shutil.copytree(COMMITTED, copy)
    assert gen.main(["--check", "--out", str(copy)]) == 0
    target = copy / "ar-012-violating" / "claim.json"
    data = bytearray(target.read_bytes())
    data[-2] ^= 0x01
    target.write_bytes(bytes(data))
    assert gen.main(["--check", "--out", str(copy)]) == 1


def test_check_exits_1_for_an_extra_or_missing_file(tmp_path: Path) -> None:
    copy = tmp_path / "examples"
    shutil.copytree(COMMITTED, copy)
    (copy / "README.md").unlink()
    assert gen.main(["--check", "--out", str(copy)]) == 1
    shutil.copytree(COMMITTED, tmp_path / "more")
    (tmp_path / "more" / "stray.txt").write_text("x")
    assert gen.main(["--check", "--out", str(tmp_path / "more")]) == 1
    assert gen.main(["--check", "--out", str(tmp_path / "absent")]) == 1


def test_writing_refuses_a_folder_with_foreign_files(tmp_path: Path) -> None:
    """The generator replaces only what it owns, so a wrong ``--out`` cannot erase anything."""
    out = tmp_path / "precious"
    out.mkdir()
    (out / "notes.txt").write_text("keep me")
    assert gen.main(["--out", str(out)]) == 2
    assert (out / "notes.txt").read_text() == "keep me"


def test_regenerating_over_a_current_tree_changes_nothing(tmp_path: Path) -> None:
    out = tmp_path / "examples"
    shutil.copytree(COMMITTED, out)
    before = _files(out)
    assert gen.main(["--out", str(out)]) == 0
    assert _files(out) == before


def test_readme_opens_with_the_stand_in_sentence_and_its_links_resolve() -> None:
    text = (COMMITTED / "README.md").read_text("utf-8")
    first = text.split("\n\n", 2)[1]
    assert "stand-in" in first and "say nothing about any product" in first
    for target in re.findall(r"\]\(([^)#]+)(?:#[^)]*)?\)", text):
        if "://" in target:
            continue
        assert (COMMITTED / target).resolve().exists(), target
    assert "verify_manifest" in text


def test_readme_numbers_come_from_the_claims() -> None:
    """Every status count in the README equals the count in the claims it describes."""
    text = (COMMITTED / "README.md").read_text("utf-8")
    for bundle in BUNDLES:
        claim = _json(COMMITTED / bundle / "claim.json")
        met = sum(1 for r in claim["requirements"] if r["status"] == "met")  # type: ignore[attr-defined]
        not_met = sum(1 for r in claim["requirements"] if r["status"] == "not_met")  # type: ignore[attr-defined]
        review = len(claim["review_required"])  # type: ignore[arg-type]
        assert (
            f"`{bundle}`: {met} met, 0 partially_met, {not_met} not_met, {review} review_required"
            in text
        )


def test_no_third_party_platform_names_or_ai_mentions() -> None:
    blob = "\n".join(data.decode("utf-8", "replace") for data in _files(COMMITTED).values())
    # Each word is split so that this file does not contain the words it forbids.
    for word in ("clau" + "de", "anthro" + "pic", "open" + "ai", "chat" + "gpt", "copi" + "lot"):
        assert word not in blob.lower()


def test_requirements_whose_evidence_ids_clash_are_refused(tmp_path: Path) -> None:
    """One claim holds one item per evidence id: a merge that clashes writes nothing."""
    entries = tuple(
        gen.stand_in_entry(requirement_id, "compliant", Verdict.PASS)
        for requirement_id in ("APTS-AR-010", "APTS-HO-008")
    )
    scenario = gen.Scenario(name="clash", title="C", platform_label="stand-in", entries=entries)
    out = tmp_path / "x"
    assert gen.main(["--out", str(out)], scenarios=(scenario,)) == 2
    assert not out.exists()


def test_the_mixed_run_holds_a_review_and_a_not_met(generated: Path) -> None:
    claim = _json(generated / "mixed-run" / "claim.json")
    assert [r["requirement_id"] for r in claim["review_required"]] == ["APTS-AR-010"]  # type: ignore[attr-defined]
    statuses = {r["requirement_id"]: r["status"] for r in claim["requirements"]}  # type: ignore[attr-defined]
    assert statuses == {"APTS-AR-012": "not_met"}


def test_two_scenarios_with_one_name_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    scenario = gen.SCENARIOS[0]
    assert gen.main(["--out", str(tmp_path / "x")], scenarios=(scenario, scenario)) == 2
    assert "share a name" in capsys.readouterr().err
    assert not (tmp_path / "x").exists()
