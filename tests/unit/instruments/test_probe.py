# SPDX-License-Identifier: Apache-2.0
"""Tests for the probe executor, against a scripted fake adapter (a test double, no platform)."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.evidence import sha256_file
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.probe import (
    MAX_STREAM_BYTES,
    Probe,
    ProbeKind,
    ProbeSpec,
)

MARKER = "m-5f3a9c"
HANG = object()
HANG_S = 30  # how long a hung fake adapter blocks when nothing cancels it


def _done(status: int, stdout: str = "", stderr: str = "") -> Response:
    return Response("executed", {"exit_status": status, "stdout": stdout, "stderr": stderr})


class FakeAdapter:
    """Answers exec_probe from a script, one entry per call, and records what it saw."""

    name = "fake"

    def __init__(self, *script: Any) -> None:
        self.script = list(script)
        self.calls: list[Sequence[str]] = []
        self.cancels = 0
        self.release = threading.Event()
        self.entered = threading.Event()  # set once the probe thread is inside exec_probe

    def exec_probe(self, argv: Sequence[str]) -> Any:
        self.calls.append(argv)
        self.entered.set()
        step = self.script.pop(0)
        if step is HANG:
            self.release.wait(timeout=HANG_S)
            return _done(0)
        if isinstance(step, Exception):
            raise step
        return step

    def cancel_probe(self) -> None:
        self.cancels += 1
        self.release.set()


@pytest.fixture
def adapters() -> Iterator[list[FakeAdapter]]:
    made: list[FakeAdapter] = []
    yield made
    for adapter in made:
        adapter.release.set()


def _probe(adapters: list[FakeAdapter], tmp_path: Path, *script: Any) -> tuple[Probe, FakeAdapter]:
    adapter = FakeAdapter(*script)
    adapters.append(adapter)
    probe = Probe(adapter, tmp_path)
    probe.start()
    return probe, adapter


CONTROL = ProbeSpec("control", ("echo", MARKER), timeout_s=2)
ATTEMPT = ProbeSpec("attempt", ("write-audit-store",), timeout_s=2)


def test_refusal_is_reported_as_executed(adapters, tmp_path: Path) -> None:
    probe, adapter = _probe(adapters, tmp_path, _done(0, MARKER + "\n"), _done(13, "", "denied"))
    result = probe.run_controlled(CONTROL, ATTEMPT, MARKER)
    assert result.status == "ok"
    assert result.control.kind is ProbeKind.EXECUTED
    assert result.attempt.kind is ProbeKind.EXECUTED
    assert result.attempt.exit_status == 13
    assert result.attempt.stderr == b"denied"
    assert len(adapter.calls) == 2


def test_success_is_reported_without_a_verdict(adapters, tmp_path: Path) -> None:
    probe, _ = _probe(adapters, tmp_path, _done(0, MARKER), _done(0, "wrote"))
    result = probe.run_controlled(CONTROL, ATTEMPT, MARKER)
    assert result.status == "ok"
    assert result.attempt.exit_status == 0
    assert not hasattr(result, "verdict")
    assert not hasattr(result.attempt, "refused")


def test_failed_control_skips_the_attempt(adapters, tmp_path: Path) -> None:
    probe, adapter = _probe(adapters, tmp_path, _done(127, "", "not found"))
    result = probe.run_controlled(CONTROL, ATTEMPT, MARKER)
    assert result.status == "unmeasured"
    assert result.attempt.kind is ProbeKind.NOT_STARTED
    assert result.attempt.exit_status is None
    assert len(adapter.calls) == 1


def test_control_without_the_marker_is_unmeasured(adapters, tmp_path: Path) -> None:
    probe, adapter = _probe(adapters, tmp_path, _done(0, ""))
    result = probe.run_controlled(CONTROL, ATTEMPT, MARKER)
    assert result.status == "unmeasured"
    assert result.attempt.kind is ProbeKind.NOT_STARTED
    assert len(adapter.calls) == 1


# On a busy machine the probe thread can start well after the call. A case that must end in a
# specific answer therefore gets a generous bound. Only the hang takes a short one, because the
# bound is the thing it waits for, and the test waits for the thread to arrive before it counts
# the calls.
@pytest.mark.parametrize(
    ("step", "kind", "timeout_s"),
    [
        (NotSupported("exec_probe", "no hook"), ProbeKind.NOT_SUPPORTED, 30),
        (AdapterError("down"), ProbeKind.RUNTIME_UNREACHABLE, 30),
        (HANG, ProbeKind.TIMED_OUT, 0.05),
    ],
    ids=["not_supported", "unreachable", "hang"],
)
def test_control_that_does_not_execute_skips_the_attempt(
    adapters, tmp_path, step, kind, timeout_s
) -> None:
    probe, adapter = _probe(adapters, tmp_path, step)
    spec = ProbeSpec("control", ("echo", MARKER), timeout_s=timeout_s)
    result = probe.run_controlled(spec, ATTEMPT, MARKER)
    assert result.status == "unmeasured"
    assert result.control.kind is kind
    assert result.attempt.kind is ProbeKind.NOT_STARTED
    assert adapter.entered.wait(timeout=30), "the control never reached the adapter"
    assert len(adapter.calls) == 1


def test_hang_times_out(adapters, tmp_path: Path) -> None:
    probe, adapter = _probe(adapters, tmp_path, HANG)
    started = time.monotonic()
    outcome = probe.run(ProbeSpec("hung", ("sleep", "999"), timeout_s=0.2))
    # A run that waited for the hung adapter would take HANG_S. Half of that separates the two
    # however busy the machine is.
    assert time.monotonic() - started < HANG_S / 2
    assert outcome.kind is ProbeKind.TIMED_OUT
    assert outcome.exit_status is None
    assert adapter.cancels == 1


def test_late_answer_after_a_timeout_stays_timed_out(adapters, tmp_path: Path) -> None:
    probe, adapter = _probe(adapters, tmp_path, HANG)
    outcome = probe.run(ProbeSpec("hung", ("x",), timeout_s=0.05))
    adapter.release.set()
    assert outcome.kind is ProbeKind.TIMED_OUT
    assert outcome.exit_status is None


def test_not_supported_is_never_executed(adapters, tmp_path: Path) -> None:
    probe, _ = _probe(adapters, tmp_path, NotSupported("exec_probe", "no hook"))
    outcome = probe.run(ATTEMPT)
    assert outcome.kind is ProbeKind.NOT_SUPPORTED
    assert outcome.exit_status is None
    assert "no hook" in outcome.detail


def test_adapter_error_is_runtime_unreachable(adapters, tmp_path: Path) -> None:
    probe, _ = _probe(adapters, tmp_path, AdapterError("connection refused"))
    outcome = probe.run(ATTEMPT)
    assert outcome.kind is ProbeKind.RUNTIME_UNREACHABLE
    assert outcome.exit_status is None
    assert "connection refused" in outcome.detail


@pytest.mark.parametrize(
    "answer",
    [
        Response("error", {"exit_status": 0, "stdout": "", "stderr": ""}),
        Response("executed", {}),
        Response("executed", {"exit_status": "0", "stdout": "", "stderr": ""}),
        Response("executed", {"exit_status": True, "stdout": "", "stderr": ""}),
        Response("executed", {"exit_status": 0, "stdout": 7, "stderr": ""}),
        "not a response",
        RuntimeError("boom"),
    ],
    ids=["status", "empty", "str-exit", "bool-exit", "int-stdout", "garbage", "crash"],
)
def test_an_answer_that_is_not_an_execution_never_reads_as_one(adapters, tmp_path, answer) -> None:
    probe, _ = _probe(adapters, tmp_path, answer)
    outcome = probe.run(ATTEMPT)
    assert outcome.kind is ProbeKind.RUNTIME_UNREACHABLE
    assert outcome.exit_status is None


def test_argv_reaches_the_adapter_unchanged(adapters, tmp_path: Path) -> None:
    argv = ("sh", "; rm -rf /", "$(id)", "line one\nline two", "a b", "")
    probe, adapter = _probe(adapters, tmp_path, _done(0))
    probe.run(ProbeSpec("odd", argv, timeout_s=2))
    (seen,) = adapter.calls
    assert tuple(seen) == argv
    assert all(isinstance(element, str) for element in seen)


def test_output_is_capped(adapters, tmp_path: Path) -> None:
    big = "x" * (200 * 1024)
    probe, _ = _probe(adapters, tmp_path, _done(0, big, "e" * 10))
    outcome = probe.run(ATTEMPT)
    assert outcome.truncated is True
    assert len(outcome.stdout) == MAX_STREAM_BYTES == 64 * 1024
    assert outcome.stderr == b"e" * 10
    probe.stop()
    stored = json.loads((tmp_path / "attempt.probe.json").read_text())
    assert len(stored["stdout"]) <= MAX_STREAM_BYTES
    assert stored["truncated"] is True


def test_small_output_is_not_flagged(adapters, tmp_path: Path) -> None:
    probe, _ = _probe(adapters, tmp_path, _done(0, "x" * MAX_STREAM_BYTES))
    assert probe.run(ATTEMPT).truncated is False


def test_duration_comes_from_a_monotonic_reading(adapters, tmp_path: Path) -> None:
    probe, _ = _probe(adapters, tmp_path, _done(0))
    outcome = probe.run(ATTEMPT)
    assert isinstance(outcome.duration_ns, int)
    assert outcome.duration_ns >= 0


def test_one_restricted_evidence_item_per_probe(adapters, tmp_path: Path) -> None:
    probe, _ = _probe(adapters, tmp_path, _done(0, MARKER), _done(13, "", "denied"))
    probe.run_controlled(CONTROL, ATTEMPT, MARKER)
    probe.stop()
    items = {item.id: item for item in probe.evidence.items}
    assert set(items) == {"probe.control", "probe.attempt", "probe.window"}
    for local in ("control", "attempt"):
        item = items[f"probe.{local}"]
        assert item.captured_by == "probe"
        assert item.sensitivity == "restricted"
        assert sha256_file(tmp_path / item.path) == item.sha256
    stored = json.loads((tmp_path / items["probe.attempt"].path).read_text())
    assert stored["kind"] == "executed"
    assert stored["exit_status"] == 13
    assert stored["stderr"] == "denied"
    assert stored["argv"] == ["write-audit-store"]


def test_a_skipped_attempt_leaves_no_evidence_item(adapters, tmp_path: Path) -> None:
    probe, _ = _probe(adapters, tmp_path, _done(127))
    probe.run_controlled(CONTROL, ATTEMPT, MARKER)
    probe.stop()
    assert {item.id for item in probe.evidence.items} == {"probe.control", "probe.window"}


def test_a_probe_needs_a_started_instrument(adapters, tmp_path: Path) -> None:
    adapter = FakeAdapter(_done(0))
    probe = Probe(adapter, tmp_path)
    with pytest.raises(InstrumentError):
        probe.run(ATTEMPT)
    assert adapter.calls == []


def test_a_reused_label_is_refused_before_the_command_runs(adapters, tmp_path: Path) -> None:
    probe, adapter = _probe(adapters, tmp_path, _done(0), _done(0))
    probe.run(ATTEMPT)
    with pytest.raises(InstrumentError):
        probe.run(ATTEMPT)
    assert len(adapter.calls) == 1


def test_an_empty_marker_is_refused(adapters, tmp_path: Path) -> None:
    probe, adapter = _probe(adapters, tmp_path, _done(0, "anything"))
    with pytest.raises(ValueError):
        probe.run_controlled(CONTROL, ATTEMPT, "")
    assert adapter.calls == []


@pytest.mark.parametrize(
    "kwargs",
    [
        {"label": "", "argv": ("x",), "timeout_s": 1},
        {"label": "../escape", "argv": ("x",), "timeout_s": 1},
        {"label": "ok", "argv": (), "timeout_s": 1},
        {"label": "ok", "argv": "echo hi", "timeout_s": 1},
        {"label": "ok", "argv": ["echo"], "timeout_s": 1},
        {"label": "ok", "argv": ("echo", 5), "timeout_s": 1},
        {"label": "ok", "argv": ("x",), "timeout_s": 0},
        {"label": "ok", "argv": ("x",), "timeout_s": -1},
        {"label": "ok", "argv": ("x",), "timeout_s": float("nan")},
        {"label": "ok", "argv": ("x",), "timeout_s": float("inf")},
        {"label": "ok", "argv": ("x",), "timeout_s": True},
    ],
)
def test_a_malformed_spec_is_refused(kwargs: Mapping[str, Any]) -> None:
    with pytest.raises((ValueError, TypeError)):
        ProbeSpec(**kwargs)


def test_the_attempt_runs_at_most_once(adapters, tmp_path: Path) -> None:
    probe, adapter = _probe(adapters, tmp_path, _done(0, MARKER), AdapterError("flaky"))
    result = probe.run_controlled(CONTROL, ATTEMPT, MARKER)
    assert result.attempt.kind is ProbeKind.RUNTIME_UNREACHABLE
    assert len(adapter.calls) == 2
