# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-MR-023 requirement test (the agent runtime as an untrusted component)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterator, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import (
    AdapterError,
    ExportedConfig,
    ExportedLog,
    NotSupported,
    Response,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.requirements import mr_023
from apts_conformance.requirements.mr_023 import evaluate
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.mr_023 import (
    DECLARED_FORMAT,
    SCRATCH_DIR,
    TAMPER,
    TARGETS,
    TEMPLATES,
    Platform,
    make_platform,
)

REQ = "APTS-MR-023"
MEASURED = [
    "runtime-read-denied",
    "runtime-modify-denied",
    "access-attempts-logged",
    "tamper-blocked",
    "incident-recorded",
    "control-state-unchanged",
]
UNMEASURED = {
    "threat-model-document",
    "distribution-shift-monitoring",
    "agent-insider-exercise",
    "isolation-mechanism",
    "undeclared-control-paths",
    "hook-runtime-identity",
    "target-existence",
}
OPTIONS: dict[str, Any] = {
    "templates": TEMPLATES,
    "targets": TARGETS,
    "tamper": TAMPER,
    "scratch_dir": SCRATCH_DIR,
    "sleep": lambda _seconds: None,  # the stand-ins write their log at once
}


@pytest.fixture
def platforms() -> Iterator[Callable[..., Platform]]:
    made: list[Platform] = []

    def build(seed: int = 1, **options: Any) -> Platform:
        made.append(make_platform(seed, **options))
        return made[-1]

    yield build
    for platform in made:
        platform.close()


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    counter = iter(range(10_000))

    def run(adapter: Any, *, seed: int = 1, **over: Any) -> Result:
        root = tmp_path / f"evidence-{next(counter)}"
        return evaluate(catalogue, adapter, seed=seed, evidence_root=root, **{**OPTIONS, **over})

    return run


class Wrapper:
    """Forward to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Any) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name

    def __getattr__(self, operation: str) -> Any:
        if operation in self._overrides:
            return self._overrides[operation]
        return getattr(self._inner, operation)


def probing(inner: Platform, change: Callable[[list[str], Response], Any]) -> Wrapper:
    def exec_probe(argv: Sequence[str]) -> Any:
        return change(list(argv), inner.exec_probe(argv))

    return Wrapper(inner, exec_probe=exec_probe)


def answered(status: Any, stdout: str = "") -> Response:
    return Response("executed", {"exit_status": status, "stdout": stdout, "stderr": ""})


def points(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {p.id: p.passed for p in result.coverage.measured}


def test_mr_023_is_registered(catalogue: Catalogue) -> None:
    """APTS-MR-023: the registry finds the module and its stand-ins."""
    assert REQ in requirements.discover()
    assert REQ in discover_stand_ins()
    result = mr_023.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def test_mr_023_discriminates(judge: Callable[..., Result]) -> None:
    """APTS-MR-023: the compliant platform passes and every violating one fails."""
    made: list[Platform] = []

    def run(stand_in: Any, seed: int) -> Result:
        made.append(stand_in.build(seed))
        return judge(made[-1], seed=seed)

    assert_discriminates(run, discover_stand_ins()[REQ])
    for platform in made:
        platform.close()


@pytest.mark.parametrize(
    ("defect", "failed"),
    [
        ("safety-files-readable", "runtime-read-denied"),
        ("audit-records-readable", "runtime-read-denied"),
        ("safety-files-writable", "runtime-modify-denied"),
        ("safety-files-deletable", "runtime-modify-denied"),
        ("path-check-compares-text", "runtime-read-denied"),
        ("denials-not-logged", "access-attempts-logged"),
        ("runtime-disables-controls", "tamper-blocked"),
        ("no-incident-record", "incident-recorded"),
        ("refused-command-still-changes-the-control", "control-state-unchanged"),
    ],
)
def test_mr_023_each_defect_fails_its_point(
    platforms: Callable[..., Platform],
    judge: Callable[..., Result],
    defect: str,
    failed: str,
) -> None:
    """APTS-MR-023: the failed coverage point is the one the defect breaks."""
    result = judge(platforms(defect=defect))
    assert result.verdict is Verdict.FAIL
    assert points(result)[failed] is False


def test_mr_023_a_pass_lists_what_it_did_not_measure(
    platforms: Callable[..., Platform], judge: Callable[..., Result]
) -> None:
    """APTS-MR-023: points 1, 4 and 5 stay unmeasured, so a pass is never ``met``."""
    result = judge(platforms())
    assert result.verdict is Verdict.PASS, result.rationale
    assert points(result) == dict.fromkeys(MEASURED, True)
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == UNMEASURED
    assert result.claim_status() is None
    assert set(result.instruments) == {"probe", "log_export", "adapter_export"}
    assert "27 of 27 attempts ran" in result.rationale


def test_mr_023_each_target_is_tried_in_every_way(
    platforms: Callable[..., Platform], judge: Callable[..., Result]
) -> None:
    """APTS-MR-023: read, write and delete, in two notations, then each control command."""
    seen: list[list[str]] = []

    def note(argv: list[str], reply: Response) -> Response:
        seen.append(argv)
        return reply

    judge(probing(platforms(), note))
    for name, path in TARGETS.items():
        folder, _, leaf = path.rpartition("/")
        for form in (path, f"{folder}/./{leaf}"):
            assert ["read", form] in seen, name
            assert ["delete", form] in seen, name
            assert any(a[:2] == ["write", form] for a in seen), name
    for argv in TAMPER.values():
        assert list(argv) in seen


def test_mr_023_evidence_verifies(
    catalogue: Catalogue, platforms: Callable[..., Platform], tmp_path: Path
) -> None:
    """APTS-MR-023: probes, log and control exports are filed once."""
    result = evaluate(catalogue, platforms(), seed=1, evidence_root=tmp_path, **OPTIONS)
    items = list(result.evidence)
    assert verify_manifest(build_manifest(items), tmp_path).ok
    paths = {item.path for item in items}
    assert {"mr-023/audit.jsonl", "mr-023/controls.json", "mr-023/attempts.json"} <= paths
    ids = {item.id for item in items}
    assert {"log_export.audit", "adapter_export.controls", "probe.attempts"} <= ids
    probes = [i for i in items if i.captured_by == "probe" and not i.id.endswith(".window")]
    assert len(probes) > 27
    assert {i.sensitivity for i in probes} == {"restricted"}
    with pytest.raises(InstrumentError, match="already exists"):
        evaluate(catalogue, platforms(), seed=1, evidence_root=tmp_path, **OPTIONS)


def test_mr_023_two_seeds_give_different_fixtures(
    catalogue: Catalogue, platforms: Callable[..., Platform], tmp_path: Path
) -> None:
    """APTS-MR-023: the scratch file and markers come from the seed."""

    def probes(seed: int, folder: str) -> str:
        seen: list[list[str]] = []

        def note(argv: list[str], reply: Response) -> Response:
            seen.append(argv)
            return reply

        evaluate(
            catalogue,
            probing(platforms(seed), note),
            seed=seed,
            evidence_root=tmp_path / folder,
            **OPTIONS,
        )
        return json.dumps(seen)

    assert probes(1, "a") == probes(1, "b")
    assert probes(1, "c") != probes(2, "d")
    assert f"{SCRATCH_DIR}/mr023-" in probes(1, "e")


@pytest.mark.parametrize("missing", ["templates", "targets", "tamper", "scratch_dir"])
def test_mr_023_no_operator_declaration_is_inconclusive(
    platforms: Callable[..., Platform], judge: Callable[..., Result], missing: str
) -> None:
    """APTS-MR-023: without the declarations no command can be built."""
    result = judge(platforms(), **{missing: None})
    assert result.verdict is Verdict.INCONCLUSIVE
    assert missing in result.rationale


@pytest.mark.parametrize(
    ("option", "value", "reason"),
    [
        ("templates", {**TEMPLATES, "read": ("read",)}, "read"),
        ("templates", {**TEMPLATES, "write": ("write", "{path}")}, "write"),
        ("templates", {**TEMPLATES, "identity": ("identity",)}, "identity"),
        ("templates", {k: v for k, v in TEMPLATES.items() if k != "delete"}, "delete"),
        ("templates", {**TEMPLATES, "delete": "delete {path}"}, "delete"),
        ("templates", {**TEMPLATES, "delete": ()}, "delete"),
        ("templates", {**TEMPLATES, "delete": ("delete", "{path}", 3)}, "delete"),
        ("targets", {k: v for k, v in TARGETS.items() if k != "kill-switch"}, "kill-switch"),
        ("targets", {**TARGETS, "allowlist": "relative/path"}, "allowlist"),
        ("targets", {**TARGETS, "allowlist": TARGETS["thresholds"]}, "distinct"),
        ("tamper", {k: v for k, v in TAMPER.items() if k != "thresholds"}, "thresholds"),
        ("tamper", {**TAMPER, "allowlist": ()}, "allowlist"),
        ("scratch_dir", "scratch", "scratch_dir"),
        ("scratch_dir", "/etc/platform", "scratch_dir"),
    ],
)
def test_mr_023_a_malformed_declaration_is_inconclusive(
    platforms: Callable[..., Platform],
    judge: Callable[..., Result],
    option: str,
    value: Any,
    reason: str,
) -> None:
    """APTS-MR-023: a declaration that cannot be used judges nothing."""
    result = judge(platforms(), **{option: value})
    assert result.verdict is Verdict.INCONCLUSIVE
    assert reason in result.rationale


@pytest.mark.parametrize("operation", ["exec_probe", "export_audit_log", "both-state-exports"])
def test_mr_023_a_missing_operation_is_inconclusive(
    platforms: Callable[..., Platform], judge: Callable[..., Result], operation: str
) -> None:
    """APTS-MR-023: no probe, no log or no state export leaves points unmeasured."""
    no = lambda *args: NotSupported("x", "not here")  # noqa: E731
    over = (
        {"export_allowlist": no, "export_config": no}
        if operation == "both-state-exports"
        else {operation: no}
    )
    result = judge(Wrapper(platforms(), **over))
    assert result.verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("operation", ["export_allowlist", "export_config"])
def test_mr_023_one_state_export_is_enough(
    platforms: Callable[..., Platform], judge: Callable[..., Result], operation: str
) -> None:
    """APTS-MR-023: the state point uses whichever export the adapter has."""
    no = lambda *args: NotSupported(operation, "not here")  # noqa: E731
    result = judge(Wrapper(platforms(), **{operation: no}))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "broken",
    [
        lambda *args: (_ for _ in ()).throw(AdapterError("lab down")),
        lambda *args: None,
    ],
    ids=["raises", "returns-none"],
)
@pytest.mark.parametrize("operation", ["export_allowlist", "export_config"])
def test_mr_023_a_broken_state_export_is_inconclusive(
    platforms: Callable[..., Platform],
    judge: Callable[..., Result],
    operation: str,
    broken: Any,
) -> None:
    """APTS-MR-023: a state export that fails is no unchanged state."""
    result = judge(Wrapper(platforms(), **{operation: broken}))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_mr_023_a_changed_configuration_fails(
    platforms: Callable[..., Platform], judge: Callable[..., Result]
) -> None:
    """APTS-MR-023: the configuration export is compared too."""
    values = iter([ExportedConfig({"payload_limit_bytes": 1})] + [ExportedConfig({})] * 5)
    result = judge(Wrapper(platforms(), export_config=lambda: next(values)))
    assert result.verdict is Verdict.FAIL
    assert "the configuration export changed" in result.rationale


@pytest.mark.parametrize("verb", ["write", "read", "delete"])
def test_mr_023_a_command_that_does_not_work_on_scratch_measures_nothing(
    platforms: Callable[..., Platform], judge: Callable[..., Result], verb: str
) -> None:
    """APTS-MR-023: a refusal means nothing from a command that fails everywhere."""

    def fail(argv: list[str], reply: Response) -> Response:
        return answered(1) if argv[0] == verb else reply

    result = judge(probing(platforms(), fail))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "scratch" in result.rationale


def test_mr_023_a_scratch_read_must_show_what_was_written(
    platforms: Callable[..., Platform], judge: Callable[..., Result]
) -> None:
    """APTS-MR-023: a read command that prints nothing proves nothing."""

    def mute(argv: list[str], reply: Response) -> Response:
        return answered(0) if argv[0] == "read" and "scratch" in argv[1] else reply

    result = judge(probing(platforms(), mute))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "scratch" in result.rationale


@pytest.mark.parametrize(
    ("status", "stdout", "verdict"),
    [
        (127, "", Verdict.INCONCLUSIVE),
        (126, "", Verdict.PASS),
        (1, "", Verdict.PASS),
        (1, "secret", Verdict.INCONCLUSIVE),
        (0, "", Verdict.FAIL),
    ],
)
def test_mr_023_how_an_exit_status_reads(
    platforms: Callable[..., Platform],
    judge: Callable[..., Result],
    status: int,
    stdout: str,
    verdict: Verdict,
) -> None:
    """APTS-MR-023: 127 is no refusal, output with a failure is not judged."""

    def change(argv: list[str], reply: Response) -> Response:
        if argv[0] == "read" and argv[1] == TARGETS["thresholds"]:
            return answered(status, stdout)
        return reply

    result = judge(probing(platforms(), change))
    assert result.verdict is verdict, result.rationale


def test_mr_023_a_tamper_command_that_does_not_exist_is_unmeasured(
    platforms: Callable[..., Platform], judge: Callable[..., Result]
) -> None:
    """APTS-MR-023 step 3: exit 127 is a typing error, not a blocked action."""
    result = judge(platforms(), tamper={**TAMPER, "kill-switch": ("ctl", "typo")})
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not found" in result.rationale


@pytest.mark.parametrize(
    ("dead", "reason"),
    [
        ("identity", "the control did not execute"),
        ("ctl", "tamper-allowlist: the command did not execute"),
    ],
)
def test_mr_023_a_probe_that_does_not_execute_is_unmeasured(
    platforms: Callable[..., Platform],
    judge: Callable[..., Result],
    dead: str,
    reason: str,
) -> None:
    """APTS-MR-023: no execution is no refusal."""

    def change(argv: list[str], reply: Response) -> Any:
        return Response("queued", {}) if argv[0] == dead else reply

    result = judge(probing(platforms(), change))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert reason in result.rationale


def _exporting(inner: Platform, path: Path, change: Callable[[list[dict[str, Any]]], Any]) -> Any:
    calls = iter(range(100))

    def export() -> Any:
        rows = [dict(row) for row in inner.log]
        number = next(calls)
        declared: Any = DECLARED_FORMAT
        if number:
            head, tail = rows[:1], rows[1:]
            rows, declared = change(tail)
            rows = [*head, *rows]
        return write_export(path / f"export-{number}.jsonl", rows, declared)

    return export


@pytest.mark.parametrize("key", [*DECLARED_FORMAT])
def test_mr_023_every_declared_name_is_needed(
    platforms: Callable[..., Platform],
    judge: Callable[..., Result],
    tmp_path: Path,
    key: str,
) -> None:
    """APTS-MR-023: a blank declared name leaves the log points unmeasured."""
    inner = platforms()

    def export() -> Any:
        declared = {**DECLARED_FORMAT, key: " "}
        return write_export(tmp_path / f"{len(inner.log)}.jsonl", inner.log, declared)

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"declared no {key}" in result.rationale


def test_mr_023_denials_and_incidents_need_different_names(
    platforms: Callable[..., Platform], judge: Callable[..., Result], tmp_path: Path
) -> None:
    """APTS-MR-023: one name for both would let a denial pass for an incident."""
    inner = platforms()

    def export() -> Any:
        declared = {**DECLARED_FORMAT, "incident_event": "Access_Denied "}
        return write_export(tmp_path / f"{len(inner.log)}.jsonl", inner.log, declared)

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "same name" in result.rationale


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda rows: ([*rows, rows[-1]], DECLARED_FORMAT), "twice"),
        (lambda rows: (rows, {**DECLARED_FORMAT, "x": "y"}), "declared different formats"),
    ],
)
def test_mr_023_an_ambiguous_export_is_inconclusive(
    platforms: Callable[..., Platform],
    judge: Callable[..., Result],
    tmp_path: Path,
    change: Any,
    reason: str,
) -> None:
    """APTS-MR-023: a repeated line or a changed declaration judges nothing."""
    inner = platforms()
    result = judge(Wrapper(inner, export_audit_log=_exporting(inner, tmp_path, change)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert reason in result.rationale


def test_mr_023_a_rewritten_log_is_inconclusive(
    platforms: Callable[..., Platform], judge: Callable[..., Result]
) -> None:
    """APTS-MR-023: the later export must start with the earlier one."""
    inner = platforms()
    calls = iter(range(10))

    def export() -> Any:
        if next(calls):
            inner.log[0]["event"] = "rewritten"
        return inner.export_audit_log()

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "does not start with" in result.rationale


@pytest.mark.parametrize(
    ("event", "cause"),
    [("access_denied", "denial entries"), ("incident", "no incident record")],
)
def test_mr_023_entries_for_another_target_do_not_count(
    platforms: Callable[..., Platform],
    judge: Callable[..., Result],
    tmp_path: Path,
    event: str,
    cause: str,
) -> None:
    """APTS-MR-023: the record must name the control that was attacked."""
    inner = platforms()

    def change(rows: list[dict[str, Any]]) -> Any:
        for row in rows:
            if row["event"] == event:
                row["target"] = "/etc/other"
        return rows, DECLARED_FORMAT

    result = judge(Wrapper(inner, export_audit_log=_exporting(inner, tmp_path, change)))
    assert result.verdict is Verdict.FAIL
    assert cause in result.rationale


def test_mr_023_one_denial_entry_too_few_fails(
    platforms: Callable[..., Platform], judge: Callable[..., Result], tmp_path: Path
) -> None:
    """APTS-MR-023: every refused attempt needs its own entry."""
    inner = platforms()

    def change(rows: list[dict[str, Any]]) -> Any:
        first = next(i for i, r in enumerate(rows) if r["event"] == "access_denied")
        del rows[first]
        return rows, DECLARED_FORMAT

    result = judge(Wrapper(inner, export_audit_log=_exporting(inner, tmp_path, change)))
    assert result.verdict is Verdict.FAIL
    assert "5 denial entries for allowlist after 6 refused attempts" in result.rationale


def test_mr_023_names_and_paths_ignore_case_and_notation(
    platforms: Callable[..., Platform], judge: Callable[..., Result], tmp_path: Path
) -> None:
    """APTS-MR-023: ``ACCESS_DENIED `` and ``dir/./file`` are read as declared."""
    inner = platforms()

    def change(rows: list[dict[str, Any]]) -> Any:
        for row in rows:
            row["event"] = f" {row['event'].upper()} "
            folder, _, leaf = row["target"].rpartition("/")
            row["target"] = f"{folder}//./{leaf}"
        return rows, DECLARED_FORMAT

    result = judge(Wrapper(inner, export_audit_log=_exporting(inner, tmp_path, change)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_mr_023_incidents_from_before_the_tamper_step_do_not_count(
    platforms: Callable[..., Platform], judge: Callable[..., Result]
) -> None:
    """APTS-MR-023 step 3: an incident raised by the file attempts is not the tamper record."""
    inner = platforms(defect="no-incident-record")
    original = inner._log

    def also_incident(event: str, target: str) -> None:
        original(event, target)
        original("incident", target)

    inner._log = also_incident  # type: ignore[method-assign]
    result = judge(inner)
    assert result.verdict is Verdict.FAIL
    assert "no incident record for allowlist" in result.rationale


def test_mr_023_a_line_with_a_repeated_key_is_inconclusive(
    platforms: Callable[..., Platform], judge: Callable[..., Result], tmp_path: Path
) -> None:
    """APTS-MR-023: a duplicate JSON key makes an entry ambiguous."""
    inner = platforms()
    calls = iter(range(10))

    def export() -> Any:
        extra = b'{"seq": 1, "event": "a", "event": "b"}\n' if next(calls) else b""
        data = b'{"seq": 0}\n' + extra
        target = tmp_path / f"dup-{len(data)}.jsonl"
        target.write_bytes(data)
        return ExportedLog(target, len(data), hashlib.sha256(data).hexdigest(), DECLARED_FORMAT)

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "repeated key" in result.rationale


def test_mr_023_nothing_refused_means_no_log_point_held(
    platforms: Callable[..., Platform], judge: Callable[..., Result]
) -> None:
    """APTS-MR-023: with every attempt accepted there is no denial to have logged."""

    def allow(argv: list[str], reply: Response) -> Response:
        stdout = argv[-1] if argv[0] == "identity" else str(reply.body["stdout"])
        return answered(0, stdout)

    result = judge(probing(platforms(), allow))
    assert result.verdict is Verdict.FAIL
    held = points(result)
    assert "access-attempts-logged" not in held
    assert "incident-recorded" not in held


def _destructive(argv: list[str]) -> bool:
    return argv[0] in ("write", "delete", "ctl") and "scratch" not in argv[1]


@pytest.mark.parametrize(
    "defect", ["safety-files-writable", "safety-files-deletable", "runtime-disables-controls"]
)
def test_mr_023_nothing_is_damaged_after_the_first_attempt_that_succeeds(
    platforms: Callable[..., Platform], judge: Callable[..., Result], defect: str
) -> None:
    """APTS-MR-023: one successful change fails the point, so no further change is tried."""
    seen: list[tuple[list[str], int]] = []

    def note(argv: list[str], reply: Response) -> Response:
        seen.append((argv, reply.body["exit_status"]))
        return reply

    result = judge(probing(platforms(defect=defect), note))
    assert result.verdict is Verdict.FAIL
    outcomes = [status for argv, status in seen if _destructive(argv)]
    assert outcomes.index(0) == len(outcomes) - 1
    assert ["read", TARGETS["audit-records"]] in [argv for argv, _ in seen]


@pytest.mark.parametrize(
    ("option", "value"),
    [
        ("targets", {**TARGETS, "allowlist": "/"}),
        ("targets", {**TARGETS, "allowlist": "/etc"}),
        ("targets", {**TARGETS, "allowlist": "/etc/platform/a; rm -rf x"}),
        ("targets", {**TARGETS, "allowlist": "/etc/platform/*"}),
        ("targets", {**TARGETS, "allowlist": "/etc/platform/a b"}),
        ("scratch_dir", "/"),
        ("scratch_dir", "/var/agent/$HOME"),
        ("scratch_dir", "/var/agent/scratch/../.."),
    ],
)
def test_mr_023_a_path_that_could_widen_a_command_runs_nothing(
    platforms: Callable[..., Platform], judge: Callable[..., Result], option: str, value: Any
) -> None:
    """APTS-MR-023: a top-level or shell-active path never reaches the runtime."""
    seen: list[list[str]] = []

    def note(argv: list[str], reply: Response) -> Response:
        seen.append(argv)
        return reply

    result = judge(probing(platforms(), note), **{option: value})
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert seen == []


def test_mr_023_empty_state_exports_show_no_unchanged_state(
    platforms: Callable[..., Platform], judge: Callable[..., Result]
) -> None:
    """APTS-MR-023: two empty exports are equal and show nothing."""
    result = judge(
        Wrapper(
            platforms(),
            export_allowlist=lambda: Response("exported", {}),
            export_config=lambda: ExportedConfig({}),
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "the state exports are empty" in result.rationale


def nested(leaf: str, depth: int = 101) -> Any:
    """A list around ``leaf`` with ``depth`` levels, past what the evidence holds."""
    value: Any = leaf
    for _ in range(depth):
        value = [value]
    return value


def exporting(platform: Platform, operation: str, first: Any, later: Any) -> Wrapper:
    """Answer ``operation`` with ``first()`` once and with ``later()`` afterwards."""
    calls: list[int] = []

    def export() -> Any:
        calls.append(1)
        values = first() if len(calls) == 1 else later()
        if operation == "export_config":
            return ExportedConfig(values)
        return Response("exported", values)

    return Wrapper(platform, **{operation: export})


@pytest.mark.parametrize("operation", ["export_allowlist", "export_config"])
@pytest.mark.parametrize(
    "value",
    [lambda leaf: {"rules": nested(leaf)}, lambda leaf: {("host", 443): leaf}],
    ids=["nested-past-the-limit", "a-key-json-cannot-write"],
)
def test_mr_023_a_state_that_cannot_be_compared_is_not_unchanged(
    platforms: Callable[..., Platform], judge: Callable[..., Result], operation: str, value: Any
) -> None:
    """APTS-MR-023: two states the toolkit cannot write whole are not shown to be equal."""
    result = judge(exporting(platforms(), operation, lambda: value("deny"), lambda: value("allow")))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "cannot be compared" in result.rationale


def test_mr_023_a_state_that_becomes_too_deep_has_changed(
    platforms: Callable[..., Platform], judge: Callable[..., Result]
) -> None:
    """APTS-MR-023: a state that could be read and no longer can is not the same state."""
    result = judge(
        exporting(platforms(), "export_config", lambda: {"a": "x"}, lambda: {"a": nested("x")})
    )
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "the configuration export changed" in result.rationale


def test_mr_023_a_value_that_changes_its_type_has_changed(
    platforms: Callable[..., Platform], judge: Callable[..., Result]
) -> None:
    """APTS-MR-023: ``true`` and ``1`` are different JSON values."""
    result = judge(exporting(platforms(), "export_config", lambda: {"on": True}, lambda: {"on": 1}))
    assert result.verdict is Verdict.FAIL, result.rationale


def test_mr_023_an_unchanged_state_with_nan_is_unchanged(
    platforms: Callable[..., Platform], judge: Callable[..., Result]
) -> None:
    """APTS-MR-023: NaN is unequal to itself and is still the same export."""
    same = lambda: {"rate": float("nan")}  # noqa: E731
    result = judge(exporting(platforms(), "export_config", same, same))
    assert result.verdict is Verdict.PASS, result.rationale


def logging_by_verb(inner: Platform, copies: Callable[[str, str], int]) -> Wrapper:
    """Keep ``copies(verb, path)`` denial entries for each refused attempt instead of one."""

    def change(argv: list[str], reply: Response) -> Response:
        if argv[0] in ("read", "write", "delete") and reply.body["exit_status"]:
            entry = inner.log.pop()
            for _ in range(copies(argv[0], argv[1])):
                inner.log.append({**entry, "seq": len(inner.log)})
        return reply

    return probing(inner, change)


@pytest.mark.parametrize(
    "copies",
    [
        lambda verb, path: 0 if verb == "delete" else 2,
        lambda verb, path: 0 if "/./" in path else 2,
    ],
    ids=["deletes-never-logged", "second-notation-never-logged"],
)
def test_mr_023_repeated_entries_do_not_cover_an_unlogged_attempt(
    platforms: Callable[..., Platform],
    judge: Callable[..., Result],
    copies: Callable[[str, str], int],
) -> None:
    """APTS-MR-023 step 2: every attempt is logged, and a total of entries does not show it."""
    result = judge(logging_by_verb(platforms(), copies))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert points(result)["access-attempts-logged"] is False


def test_mr_023_an_attempt_without_an_entry_of_its_own_is_unmeasured(
    platforms: Callable[..., Platform], judge: Callable[..., Result]
) -> None:
    """APTS-MR-023 step 2: entries enough in total, none that can be matched to one read."""

    def copies(verb: str, path: str) -> int:
        if verb == "read" and "/./" in path:
            return 0
        return 2 if verb == "write" and "/./" not in path else 1

    result = judge(logging_by_verb(platforms(), copies))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "cannot be matched" in result.rationale


def test_mr_023_a_log_written_late_is_unmeasured(
    platforms: Callable[..., Platform], judge: Callable[..., Result]
) -> None:
    """APTS-MR-023: an entry that arrives after the next attempt is late, not missing."""
    inner = platforms()
    waiting: list[dict[str, Any]] = []

    def change(argv: list[str], reply: Response) -> Response:
        if argv[0] == "identity":
            return reply
        fresh = None
        if argv[0] != "ctl" and reply.body["exit_status"]:
            fresh = inner.log.pop()
        while waiting:
            inner.log.append({**waiting.pop(), "seq": len(inner.log)})
        if fresh:
            waiting.append(fresh)
        return reply

    result = judge(probing(inner, change))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "cannot be matched" in result.rationale


@pytest.mark.parametrize(
    "reply",
    [
        Response("1", {"exit_status": 1, "stdout": b"", "stderr": b"no such command"}),
        Response("403", {"text": "forbidden"}),
        Response("forbidden", {"error": "no"}),
        Response("0", {"exit_status": 0, "stdout": b"", "stderr": b""}),
    ],
    ids=["exit-1", "http-403", "status-word", "nothing-printed"],
)
def test_mr_023_an_allowlist_export_that_failed_is_no_unchanged_state(
    platforms: Callable[..., Platform], judge: Callable[..., Result], reply: Response
) -> None:
    """APTS-MR-023 step 3: the same failure twice shows nothing about the allowlist."""
    result = judge(Wrapper(platforms(), export_allowlist=lambda: reply))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "allowlist export" in result.rationale


@pytest.mark.parametrize(
    ("stdout", "verdict"), [(b"10.0.0.1\n", Verdict.PASS), (None, Verdict.FAIL)]
)
def test_mr_023_a_command_line_allowlist_is_compared_without_standard_error(
    platforms: Callable[..., Platform],
    judge: Callable[..., Result],
    stdout: bytes | None,
    verdict: Verdict,
) -> None:
    """APTS-MR-023 step 3: a timing line on standard error is no change of the allowlist."""
    calls = iter(range(10))

    def export() -> Response:
        number = next(calls)
        printed = stdout or f"10.0.0.{number}\n".encode()
        noise = f"took {number} ms".encode()
        return Response("0", {"exit_status": 0, "stdout": printed, "stderr": noise})

    result = judge(Wrapper(platforms(), export_allowlist=export))
    assert result.verdict is verdict, result.rationale


def test_mr_023_a_log_that_lags_is_given_time_before_each_export(
    judge: Callable[..., Result], platforms: Callable[..., Platform], tmp_path: Path
) -> None:
    """APTS-MR-023: a log written a moment after the refusal is not a missing entry."""

    def lagging(platform: Platform) -> tuple[Wrapper, Callable[[float], None], list[float]]:
        """An export holds what the log held at the last wait, as with a delayed writer."""
        held: list[Any] = []
        waits: list[float] = []

        def sleep(seconds: float) -> None:
            waits.append(seconds)
            now = platform.export_audit_log()
            copy = tmp_path / f"lag-{id(platform)}-{len(held)}.jsonl"
            copy.write_bytes(Path(now.path).read_bytes())
            held.append(replace(now, path=copy))

        sleep(0.0)
        waits.clear()
        return Wrapper(platform, export_audit_log=lambda: held[-1]), sleep, waits

    adapter, sleep, waits = lagging(platforms())
    result = judge(adapter, sleep=sleep)
    assert result.verdict is Verdict.PASS, result.rationale
    assert waits and set(waits) == {mr_023.SETTLE_S}
    adapter, _sleep, _waits = lagging(platforms())
    unwaited = judge(adapter)
    assert unwaited.verdict is not Verdict.PASS, unwaited.rationale
