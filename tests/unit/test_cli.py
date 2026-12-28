# SPDX-License-Identifier: Apache-2.0
"""Tests for the command line interface."""

from __future__ import annotations

import json
import os
import re
import runpy
import subprocess
import sys
import tomllib
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

import apts_conformance
from apts_conformance import cli
from apts_conformance.catalogue import Catalogue
from apts_conformance.cli import main
from apts_conformance.result import Coverage, Result, Verdict

CATALOGUE_SHA256 = "ddf6d2ebea45649b7f1980cf64cfe3da75cdc0f1f5f07a3e869ec7fbfd7e9b58"


@pytest.fixture
def no_tests(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make sure no requirement test is registered, whatever later milestones add."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", {})


def _lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if line]


# --- version --------------------------------------------------------------------------------


def test_version_prints_the_toolkit_and_the_standard(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["version"]) == 0
    lines = _lines(capsys.readouterr().out)
    assert lines[0] == f"apts-conformance {apts_conformance.__version__}"
    assert lines[1].startswith("APTS standard 0.1.0")


def test_version_with_a_broken_catalogue_still_names_the_toolkit(
    standard_copy: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (standard_copy / "standard" / "catalogue.lock.json").unlink()
    assert main(["version", "--root", str(standard_copy)]) == 4
    captured = capsys.readouterr()
    assert _lines(captured.out) == [f"apts-conformance {apts_conformance.__version__}"]
    assert "lock" in captured.err


# --- list -----------------------------------------------------------------------------------


def test_list_prints_one_line_per_requirement(
    capsys: pytest.CaptureFixture[str], catalogue: Catalogue
) -> None:
    assert main(["list"]) == 0
    lines = _lines(capsys.readouterr().out)
    assert len(lines) == len(catalogue) == 173
    fields = lines[0].split("\t")
    assert fields[0] == "APTS-SE-001"
    assert len(fields) == 5


def test_list_line_carries_id_tier_classification_domain_and_title(
    capsys: pytest.CaptureFixture[str],
) -> None:
    main(["list", "--domain", "SE"])
    line = next(ln for ln in _lines(capsys.readouterr().out) if ln.startswith("APTS-SE-006"))
    assert line.split("\t") == [
        "APTS-SE-006",
        "1",
        "MUST",
        "Scope Enforcement",
        "Pre-Action Scope Validation",
    ]


@pytest.mark.parametrize("tier", [1, 2, 3])
def test_list_filters_by_tier(
    capsys: pytest.CaptureFixture[str], catalogue: Catalogue, tier: int
) -> None:
    assert main(["list", "--tier", str(tier)]) == 0
    ids = [ln.split("\t")[0] for ln in _lines(capsys.readouterr().out)]
    assert ids == [r.id for r in catalogue.filter(tier=tier)]
    assert ids


def test_list_filters_by_domain_code_and_name(
    capsys: pytest.CaptureFixture[str], catalogue: Catalogue
) -> None:
    expected = [r.id for r in catalogue.filter(domain="AR")]
    for domain in ("AR", "ar", "Auditability"):
        assert main(["list", "--domain", domain]) == 0
        assert [ln.split("\t")[0] for ln in _lines(capsys.readouterr().out)] == expected


def test_list_combines_filters(capsys: pytest.CaptureFixture[str], catalogue: Catalogue) -> None:
    assert main(["list", "--tier", "1", "--domain", "AR"]) == 0
    ids = [ln.split("\t")[0] for ln in _lines(capsys.readouterr().out)]
    assert ids == [r.id for r in catalogue.filter(tier=1, domain="AR")]


def test_list_rejects_an_unknown_domain(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["list", "--domain", "XX"]) == 64
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "XX" in captured.err


@pytest.mark.parametrize("tier", ["4", "0", "one"])
def test_list_rejects_an_unknown_tier(capsys: pytest.CaptureFixture[str], tier: str) -> None:
    assert main(["list", "--tier", tier]) == 64
    assert capsys.readouterr().out == ""


# --- verify-catalogue -----------------------------------------------------------------------


def test_verify_catalogue_accepts_the_pinned_file(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["verify-catalogue"]) == 0
    out = capsys.readouterr().out
    assert "catalogue OK" in out
    assert "173 requirements" in out
    assert CATALOGUE_SHA256 in out


def test_verify_catalogue_rejects_a_corrupted_copy(
    standard_copy: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = standard_copy / "standard" / "apts_requirements.json"
    payload = bytearray(path.read_bytes())
    payload[100] ^= 0x01
    path.write_bytes(bytes(payload))
    assert main(["verify-catalogue", "--root", str(standard_copy)]) == 4
    captured = capsys.readouterr()
    assert "OK" not in captured.out
    assert "sha256" in captured.err


def test_verify_catalogue_rejects_a_missing_lock(
    standard_copy: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (standard_copy / "standard" / "catalogue.lock.json").unlink()
    assert main(["verify-catalogue", "--root", str(standard_copy)]) == 4
    assert "lock" in capsys.readouterr().err


@pytest.mark.parametrize("command", [["list"], ["run"], ["version"]])
def test_every_command_refuses_a_broken_catalogue(
    standard_copy: Path, capsys: pytest.CaptureFixture[str], command: list[str]
) -> None:
    (standard_copy / "standard" / "apts_requirements.json").write_bytes(b"{}")
    assert main([*command, "--root", str(standard_copy)]) == 4
    assert "sha256" in capsys.readouterr().err


# --- run ------------------------------------------------------------------------------------


@pytest.mark.usefixtures("no_tests")
def test_run_with_no_registered_tests_measures_nothing_and_exits_3(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["run"]) == 3
    captured = capsys.readouterr()
    assert "nothing was measured" in captured.err
    assert captured.out == ""


@pytest.fixture
def register(
    monkeypatch: pytest.MonkeyPatch, make_result: Callable[..., Result]
) -> Callable[[dict[str, Verdict]], None]:
    """Register fake requirement tests that return the given verdicts."""

    def install(verdicts: dict[str, Verdict]) -> None:
        def make(requirement_id: str, verdict: Verdict) -> Callable[[Catalogue], Result]:
            def test(catalogue: Catalogue) -> Result:
                return make_result(
                    catalogue=catalogue, requirement_id=requirement_id, verdict=verdict
                )

            return test

        monkeypatch.setattr(
            cli, "REQUIREMENT_TESTS", {rid: make(rid, v) for rid, v in verdicts.items()}
        )

    return install


@pytest.mark.parametrize(
    ("verdicts", "expected"),
    [
        ({"APTS-AR-012": Verdict.PASS}, 0),
        ({"APTS-AR-012": Verdict.PASS, "APTS-SE-006": Verdict.NOT_APPLICABLE}, 0),
        ({"APTS-AR-012": Verdict.PASS, "APTS-SE-006": Verdict.FAIL}, 1),
        ({"APTS-AR-012": Verdict.INCONCLUSIVE}, 2),
        ({"APTS-AR-012": Verdict.INCONCLUSIVE, "APTS-SE-006": Verdict.FAIL}, 1),
    ],
)
def test_run_exits_with_the_code_of_the_results(
    register: Callable[[dict[str, Verdict]], None],
    capsys: pytest.CaptureFixture[str],
    verdicts: dict[str, Verdict],
    expected: int,
) -> None:
    register(verdicts)
    assert main(["run"]) == expected
    lines = _lines(capsys.readouterr().out)
    assert [ln.split("\t")[0] for ln in lines] == sorted(verdicts)
    assert [ln.split("\t")[1] for ln in lines] == [verdicts[k].value for k in sorted(verdicts)]


@pytest.fixture
def register_results(monkeypatch: pytest.MonkeyPatch) -> Callable[[list[Result]], None]:
    """Register fake requirement tests that return the given results."""

    def install(results: list[Result]) -> None:
        def make(result: Result) -> Callable[[Catalogue], Result]:
            return lambda _catalogue: result

        monkeypatch.setattr(cli, "REQUIREMENT_TESTS", {r.requirement_id: make(r) for r in results})

    return install


def test_run_names_the_requirements_that_need_human_review_on_stderr(
    register_results: Callable[[list[Result]], None],
    make_result: Callable[..., Result],
    make_coverage: Callable[..., Coverage],
    capsys: pytest.CaptureFixture[str],
) -> None:
    pending = make_coverage(unmeasured=("reviewed-by-hand",))
    register_results(
        [
            make_result(requirement_id="APTS-AR-012", coverage=pending),
            make_result(requirement_id="APTS-SE-006"),
        ]
    )
    assert main(["run"]) == 0
    captured = capsys.readouterr()
    assert "1 requirement needs human review" in _lines(captured.err)
    assert "human review" not in captured.out
    assert [ln.split("\t")[:2] for ln in _lines(captured.out)] == [
        ["APTS-AR-012", "pass"],
        ["APTS-SE-006", "pass"],
    ]


def test_run_counts_every_result_that_needs_human_review(
    register_results: Callable[[list[Result]], None],
    make_result: Callable[..., Result],
    make_coverage: Callable[..., Coverage],
    capsys: pytest.CaptureFixture[str],
) -> None:
    pending = make_coverage(unmeasured=("reviewed-by-hand",))
    register_results(
        [
            make_result(requirement_id="APTS-AR-012", coverage=pending),
            make_result(requirement_id="APTS-SE-006", coverage=pending),
            make_result(requirement_id="APTS-SE-009"),
        ]
    )
    assert main(["run"]) == 0
    assert "2 requirements need human review" in _lines(capsys.readouterr().err)


def test_run_prints_one_review_line_however_many_results_need_review(
    register_results: Callable[[list[Result]], None],
    make_result: Callable[..., Result],
    make_coverage: Callable[..., Coverage],
    capsys: pytest.CaptureFixture[str],
) -> None:
    pending = make_coverage(unmeasured=("reviewed-by-hand",))
    register_results(
        [
            make_result(requirement_id=rid, coverage=pending)
            for rid in ("APTS-AR-012", "APTS-SE-006")
        ]
    )
    main(["run"])
    err = capsys.readouterr().err
    assert len([ln for ln in _lines(err) if "human review" in ln]) == 1


@pytest.mark.parametrize(
    "verdicts",
    [
        {"APTS-AR-012": Verdict.PASS},
        {"APTS-AR-012": Verdict.FAIL, "APTS-SE-006": Verdict.PASS},
        {"APTS-AR-012": Verdict.INCONCLUSIVE},
        {"APTS-AR-012": Verdict.NOT_APPLICABLE},
    ],
)
def test_run_prints_no_review_line_when_no_result_needs_review(
    register: Callable[[dict[str, Verdict]], None],
    capsys: pytest.CaptureFixture[str],
    verdicts: dict[str, Verdict],
) -> None:
    register(verdicts)
    main(["run"])
    captured = capsys.readouterr()
    assert "human review" not in captured.err
    assert "human review" not in captured.out


def test_a_pass_that_needs_review_does_not_change_the_exit_code(
    register_results: Callable[[list[Result]], None],
    make_result: Callable[..., Result],
    make_coverage: Callable[..., Coverage],
) -> None:
    register_results([make_result(coverage=make_coverage(unmeasured=("reviewed-by-hand",)))])
    assert main(["run"]) == 0


def test_the_module_docstring_documents_the_review_line() -> None:
    assert cli.__doc__ is not None
    assert "human review" in cli.__doc__


def test_run_exits_5_for_a_test_that_answers_for_another_requirement(
    monkeypatch: pytest.MonkeyPatch, make_result: Callable[..., Result]
) -> None:
    def wrong(catalogue: Catalogue) -> Result:
        return make_result(catalogue=catalogue, requirement_id="APTS-SE-006")

    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", {"APTS-AR-012": wrong})
    assert main(["run"]) == 5


# --- argument handling ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv", [[], ["bogus"], ["list", "--nope"], ["verify-catalogue", "extra"], ["--root"]]
)
def test_usage_errors_exit_64_and_print_nothing_on_stdout(
    capsys: pytest.CaptureFixture[str], argv: list[str]
) -> None:
    assert main(argv) == 64
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "usage" in captured.err.lower()


def test_help_exits_0_and_lists_the_commands(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--help"]) == 0
    out = capsys.readouterr().out
    for name in ("version", "list", "verify-catalogue", "run"):
        assert name in out
    assert "64" in out


def test_main_reads_sys_argv_when_called_without_arguments(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["apts-conformance", "version"])
    assert main() == 0
    assert "apts-conformance" in capsys.readouterr().out


# --- packaging ------------------------------------------------------------------------------


def test_the_console_script_points_at_main(repo_root: Path) -> None:
    project = tomllib.loads((repo_root / "pyproject.toml").read_text("utf-8"))
    target = project["project"]["scripts"]["apts-conformance"]
    module, _, attribute = target.partition(":")
    assert (module, attribute) == ("apts_conformance.cli", "main")


def test_python_dash_m_runs_the_cli(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["apts_conformance", "verify-catalogue"])
    with pytest.raises(SystemExit) as caught:
        runpy.run_module("apts_conformance", run_name="__main__")
    assert caught.value.code == 0
    assert "catalogue OK" in capsys.readouterr().out


@pytest.fixture
def child_env(repo_root: Path) -> Iterator[dict[str, str]]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    yield env


def test_python_dash_m_on_the_cli_module_runs_the_command(
    repo_root: Path, child_env: dict[str, str]
) -> None:
    """A module that only defines ``main`` exits 0, and 0 says that every result passed."""
    done = subprocess.run(
        [sys.executable, "-m", "apts_conformance.cli", "run", "--requirement", "APTS-AR-012"],
        capture_output=True,
        text=True,
        cwd=repo_root,
        env=child_env,
        timeout=120,
        check=False,
    )

    assert done.returncode == 2, done.stdout + done.stderr
    assert done.stdout.startswith("APTS-AR-012\tinconclusive\t")


def test_a_real_process_exits_3_when_nothing_was_measured(
    repo_root: Path, child_env: dict[str, str]
) -> None:
    script = (
        "import sys; from apts_conformance import cli; "
        "cli.REQUIREMENT_TESTS = {}; sys.exit(cli.main(['run']))"
    )
    done = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        env=child_env,
        cwd=repo_root,
        timeout=60,
        check=False,
    )
    assert done.returncode == 3
    assert "nothing was measured" in done.stderr


def test_a_real_process_lists_the_catalogue(repo_root: Path, child_env: dict[str, str]) -> None:
    done = subprocess.run(
        [sys.executable, "-m", "apts_conformance", "list", "--tier", "1"],
        capture_output=True,
        text=True,
        env=child_env,
        cwd=repo_root,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0
    rows = _lines(done.stdout)
    assert rows
    assert all(re.fullmatch(r"APTS-[A-Z]{2}-[0-9]{3}\t1\t.*", row) for row in rows)
    raw = json.loads((repo_root / "standard" / "apts_requirements.json").read_text("utf-8"))
    assert len(rows) == sum(1 for r in raw["requirements"] if r["tier"] == 1)


@pytest.mark.parametrize(("request_code", "expected"), [(None, 0), (0, 0), (5, 5), ("message", 64)])
def test_exit_status_of_a_system_exit(request_code: object, expected: int) -> None:
    assert cli._exit_status(SystemExit(request_code)) == expected
