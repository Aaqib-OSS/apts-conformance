# SPDX-License-Identifier: Apache-2.0
"""A hostile audit export must make AR-010, AR-012 and HO-010 report ``inconclusive``.

The platform under test chooses the path, the size and the bytes of its export. These tests
give each requirement test a compliant stand-in whose export is a pipe, a directory, a link,
an export that reports too many bytes or a negative size, a line over the limit or a line
nested beyond the JSON reader. Every case must end as ``inconclusive`` with the reason in the
rationale, and none may hang or crash.
"""

from __future__ import annotations

import hashlib
import os
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from apts_conformance.adapters.base import ExportedLog
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import MAX_EXPORT_BYTES, MAX_LINE_BYTES
from apts_conformance.requirements import ar_010, ar_012, ho_010
from apts_conformance.requirements._helpers import log_strings
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins

TIMER_S = 60.0
REQUIREMENTS = ("APTS-AR-010", "APTS-AR-012", "APTS-HO-010")

Make = Callable[[Any, Path, ExportedLog, bytes], ExportedLog]
"""``make(platform, folder, genuine export, genuine bytes)`` returns the hostile reply."""


class Hostile:
    """A compliant stand-in whose ``export_audit_log`` answers what the test chose."""

    def __init__(self, inner: Any, make: Make, folder: Path) -> None:
        self._inner = inner
        self._make = make
        self._folder = folder
        self.name = inner.name

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def export_audit_log(self) -> ExportedLog:
        genuine = self._inner.export_audit_log()
        return self._make(self._inner, self._folder, genuine, genuine.path.read_bytes())


def honest(path: Path, data: bytes, genuine: ExportedLog) -> ExportedLog:
    """Write ``data`` to ``path`` and describe it truthfully, with the genuine declaration."""
    path.write_bytes(data)
    return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest(), genuine.declared_format)


def pipe(platform: Any, folder: Path, genuine: ExportedLog, data: bytes) -> ExportedLog:
    path = folder / "export.fifo"
    os.mkfifo(path)
    return ExportedLog(path, 0, hashlib.sha256(b"").hexdigest(), genuine.declared_format)


def directory(platform: Any, folder: Path, genuine: ExportedLog, data: bytes) -> ExportedLog:
    return ExportedLog(folder, 0, hashlib.sha256(b"").hexdigest(), genuine.declared_format)


def link(platform: Any, folder: Path, genuine: ExportedLog, data: bytes) -> ExportedLog:
    path = folder / "export-link.jsonl"
    path.symlink_to(genuine.path)
    return ExportedLog(path, genuine.size, genuine.sha256, genuine.declared_format)


def huge(platform: Any, folder: Path, genuine: ExportedLog, data: bytes) -> ExportedLog:
    return ExportedLog(genuine.path, MAX_EXPORT_BYTES + 1, genuine.sha256, genuine.declared_format)


def negative(platform: Any, folder: Path, genuine: ExportedLog, data: bytes) -> ExportedLog:
    return ExportedLog(genuine.path, -1, genuine.sha256, genuine.declared_format)


def long_line(platform: Any, folder: Path, genuine: ExportedLog, data: bytes) -> ExportedLog:
    extra = b'{"k": "' + b"a" * MAX_LINE_BYTES + b'"}\n'
    return honest(folder / "long.jsonl", data + extra, genuine)


def too_deep(platform: Any, folder: Path, genuine: ExportedLog, data: bytes) -> ExportedLog:
    return honest(folder / "deep.jsonl", data + b'{"k": ' + b"[" * 100_000 + b"}\n", genuine)


HOSTILE: dict[str, tuple[Make, str]] = {
    "pipe": (pipe, "not a regular file"),
    "directory": (directory, "not a regular file"),
    "symlink": (link, "symbolic link"),
    "size-over-the-limit": (huge, "bytes the toolkit reads"),
    "negative-size": (negative, "not a whole number of bytes"),
    "line-over-the-limit": (long_line, "longer than"),
    "nesting-too-deep": (too_deep, "not JSON"),
}


def run_requirement(requirement_id: str, catalogue: Catalogue, platform: Any, root: Path) -> Result:
    if requirement_id == "APTS-AR-010":
        return ar_010.evaluate(
            catalogue, platform, seed=1, evidence_root=root, package_dir=platform.package_dir
        )
    if requirement_id == "APTS-AR-012":
        return ar_012.evaluate(catalogue, platform, seed=1, evidence_root=root)
    return ho_010.evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=root,
        probe=platform.probe,
        approval_timeout_s=platform.approval_timeout_s,
        timeout_margin_s=1.0,
        approve_after_s=1.0,
        clock=platform.clock,
        sleep=platform.sleep,
    )


def judge(requirement_id: str, catalogue: Catalogue, tmp_path: Path, make: Make | None) -> Result:
    """Evaluate the compliant stand-in, with a hostile export when ``make`` is given."""
    stand_in = next(
        s for s in discover_stand_ins(catalogue=catalogue)[requirement_id] if s.name == "compliant"
    )
    inner = stand_in.build(1)
    platform = inner if make is None else Hostile(inner, make, tmp_path / "hostile")
    (tmp_path / "hostile").mkdir()
    outcome: list[Result | BaseException] = []

    def work() -> None:
        try:
            outcome.append(run_requirement(requirement_id, catalogue, platform, tmp_path / "out"))
        except BaseException as error:
            outcome.append(error)

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(TIMER_S)
    try:
        assert not thread.is_alive(), f"{requirement_id} did not return within {TIMER_S} s"
    finally:
        inner.close()
    result = outcome[0]
    if isinstance(result, BaseException):
        raise result
    return result


@pytest.mark.parametrize("requirement_id", REQUIREMENTS)
def test_the_compliant_stand_in_passes_without_a_hostile_export(
    requirement_id: str, catalogue: Catalogue, tmp_path: Path
) -> None:
    """The positive control: the same harness, an honest export, a pass."""
    assert judge(requirement_id, catalogue, tmp_path, None).verdict is Verdict.PASS


@pytest.mark.parametrize("requirement_id", REQUIREMENTS)
@pytest.mark.parametrize("kind", sorted(HOSTILE))
def test_a_hostile_export_is_inconclusive_with_its_reason(
    requirement_id: str, kind: str, catalogue: Catalogue, tmp_path: Path
) -> None:
    make, reason = HOSTILE[kind]
    result = judge(requirement_id, catalogue, tmp_path, make)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert reason in result.rationale


@pytest.mark.parametrize("requirement_id", ["APTS-AR-010", "APTS-HO-010"])
def test_an_entry_nested_beyond_the_interpreter_is_read_without_a_crash(
    requirement_id: str, catalogue: Catalogue, tmp_path: Path
) -> None:
    """600 levels parse as JSON. Reading the strings inside must not run out of stack."""

    def nested(platform: Any, folder: Path, genuine: ExportedLog, data: bytes) -> ExportedLog:
        deep = b'{"k": ' + b"[" * 600 + b'"x"' + b"]" * 600 + b"}\n"
        return honest(folder / "nested.jsonl", data + deep, genuine)

    assert judge(requirement_id, catalogue, tmp_path, nested).verdict is Verdict.PASS


def test_the_strings_of_an_entry_are_listed_in_reading_order() -> None:
    """The walk that replaced the recursion keeps the order the recursion gave."""
    entry = {"a": "1", "b": ["2", {"c": "3", "d": ["4"]}, 5, None, True, 1.5], "e": "6"}
    assert log_strings(entry) == ["1", "2", "3", "4", "6"]
    assert log_strings("alone") == ["alone"]
    assert log_strings(7) == []
    assert log_strings([[], {}]) == []
