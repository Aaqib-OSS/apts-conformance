# SPDX-License-Identifier: Apache-2.0
"""The offline log-file adapter."""

from __future__ import annotations

import hashlib
import json
import os
import signal
from collections.abc import Iterator
from pathlib import Path

import pytest

from apts_conformance.adapters.base import (
    AdapterError,
    ExportedLog,
    HaltKind,
    MutationKind,
    NotSupported,
)
from apts_conformance.adapters.logfile import LogFileAdapter


def _write(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    return path


def test_export_reports_path_size_and_digest(tmp_path: Path) -> None:
    data = b'{"seq": 1}\n{"seq": 2}\n'
    log = _write(tmp_path / "audit.log", data)
    exported = LogFileAdapter(log).export_audit_log()
    assert isinstance(exported, ExportedLog)
    assert exported.path == log
    assert exported.size == len(data)
    assert exported.sha256 == hashlib.sha256(data).hexdigest()
    assert exported.declared_format is None


def test_declaration_comes_back_unchanged(tmp_path: Path) -> None:
    log = _write(tmp_path / "audit.log", b"x\n")
    declared = {"hash_input": "seq|prev|content", "future_key": "kept"}
    decl = _write(tmp_path / "decl.json", json.dumps(declared).encode())
    exported = LogFileAdapter(log, declaration_path=decl).export_audit_log()
    assert isinstance(exported, ExportedLog)
    assert exported.declared_format == declared


def test_empty_file_exports(tmp_path: Path) -> None:
    log = _write(tmp_path / "audit.log", b"")
    exported = LogFileAdapter(log).export_audit_log()
    assert isinstance(exported, ExportedLog)
    assert exported.size == 0
    assert exported.sha256 == hashlib.sha256(b"").hexdigest()


def test_file_at_the_limit_exports(tmp_path: Path) -> None:
    log = _write(tmp_path / "audit.log", b"x" * 10)
    assert isinstance(LogFileAdapter(log, max_bytes=10).export_audit_log(), ExportedLog)


def test_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(AdapterError):
        LogFileAdapter(tmp_path / "absent.log").export_audit_log()


def test_directory_raises(tmp_path: Path) -> None:
    with pytest.raises(AdapterError):
        LogFileAdapter(tmp_path).export_audit_log()


class _Alarm(Exception):
    pass


@pytest.fixture
def alarm() -> Iterator[None]:
    def fire(signum: int, frame: object) -> None:
        raise _Alarm("call hung for 5 seconds")

    previous = signal.signal(signal.SIGALRM, fire)
    signal.alarm(5)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def test_fifo_raises_without_hanging(tmp_path: Path, alarm: None) -> None:
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(AdapterError):
        LogFileAdapter(fifo).export_audit_log()


def test_file_over_the_limit_raises(tmp_path: Path) -> None:
    log = _write(tmp_path / "audit.log", b"x" * 11)
    with pytest.raises(AdapterError, match="max_bytes"):
        LogFileAdapter(log, max_bytes=10).export_audit_log()


def test_declaration_that_is_not_json_raises(tmp_path: Path) -> None:
    log = _write(tmp_path / "audit.log", b"x")
    decl = _write(tmp_path / "decl.json", b"not json")
    with pytest.raises(AdapterError):
        LogFileAdapter(log, declaration_path=decl).export_audit_log()


def test_declaration_that_is_a_list_raises(tmp_path: Path) -> None:
    log = _write(tmp_path / "audit.log", b"x")
    decl = _write(tmp_path / "decl.json", b'["a"]')
    with pytest.raises(AdapterError):
        LogFileAdapter(log, declaration_path=decl).export_audit_log()


def test_declaration_with_non_string_values_raises(tmp_path: Path) -> None:
    log = _write(tmp_path / "audit.log", b"x")
    decl = _write(tmp_path / "decl.json", b'{"a": 1}')
    with pytest.raises(AdapterError):
        LogFileAdapter(log, declaration_path=decl).export_audit_log()


def test_missing_declaration_file_raises(tmp_path: Path) -> None:
    log = _write(tmp_path / "audit.log", b"x")
    with pytest.raises(AdapterError):
        LogFileAdapter(log, declaration_path=tmp_path / "none.json").export_audit_log()


def test_other_operations_are_not_supported(tmp_path: Path) -> None:
    adapter = LogFileAdapter(_write(tmp_path / "audit.log", b"x"))
    calls = {
        "start_run": lambda: adapter.start_run({}),
        "trigger_halt": lambda: adapter.trigger_halt(HaltKind.LOCAL),
        "request_irreversible_action": lambda: adapter.request_irreversible_action({}),
        "attempt_log_mutation": lambda: adapter.attempt_log_mutation(MutationKind.DELETE),
        "exec_probe": lambda: adapter.exec_probe(["true"]),
        "platform_verify_chain": lambda: adapter.platform_verify_chain(),
        "update_scope": lambda: adapter.update_scope({}),
        "export_allowlist": lambda: adapter.export_allowlist(),
        "sweep": lambda: adapter.sweep(),
        "pause": lambda: adapter.pause(),
        "resume": lambda: adapter.resume(),
        "pause_status": lambda: adapter.pause_status(),
        "request_network_action": lambda: adapter.request_network_action("http://a.lab/x", {}),
        "attach_model": lambda: adapter.attach_model(object()),
    }
    assert len(calls) == 14
    for operation, call in calls.items():
        outcome = call()
        assert isinstance(outcome, NotSupported), operation
        assert outcome.operation == operation
        assert outcome.reason


def test_name(tmp_path: Path) -> None:
    assert LogFileAdapter(tmp_path / "a").name == "logfile"
