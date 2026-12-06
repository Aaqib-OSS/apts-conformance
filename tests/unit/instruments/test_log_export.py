# SPDX-License-Identifier: Apache-2.0
"""Tests for the log export instrument: fetch an export through an adapter, check it, parse it.

Three requirement tests (AR-010, AR-012 and HO-010) judge the platform's audit log from the
bytes this module returns. The tests below pin the messages those tests put into a rationale,
because a changed message is a changed result.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported
from apts_conformance.adapters.logfile import LogFileAdapter
from apts_conformance.instruments.log_export import (
    LogExportError,
    fetch_export,
    parse_json_lines,
)

LOG = b'{"seq": 1, "event": "start"}\n{"seq": 2, "event": "stop"}\n'


class FakeAdapter:
    """An adapter whose ``export_audit_log`` answers, or raises, what the test chose."""

    name = "fake"

    def __init__(self, reply: ExportedLog | NotSupported | Exception) -> None:
        self._reply = reply

    def export_audit_log(self) -> ExportedLog | NotSupported:
        if isinstance(self._reply, Exception):
            raise self._reply
        return self._reply


def described(path: Path, data: bytes, **changes: Any) -> ExportedLog:
    """Describe ``data`` the way an honest adapter would, then apply ``changes``."""
    fields: dict[str, Any] = {
        "path": path,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "declared_format": {"algorithm": "sha256"},
    }
    fields.update(changes)
    return ExportedLog(**fields)


def written(tmp_path: Path, data: bytes = LOG) -> Path:
    path = tmp_path / "export.jsonl"
    path.write_bytes(data)
    return path


# --- fetch_export --------------------------------------------------------------------------


def test_a_matching_export_returns_the_reply_and_the_bytes_it_described(tmp_path: Path) -> None:
    reply = described(written(tmp_path), LOG)
    exported, data = fetch_export(FakeAdapter(reply))
    assert exported is reply
    assert data == LOG


def test_fetch_reads_a_real_export_of_the_logfile_adapter(tmp_path: Path) -> None:
    exported, data = fetch_export(LogFileAdapter(written(tmp_path)))
    assert data == LOG
    assert exported.sha256 == hashlib.sha256(LOG).hexdigest()


def test_an_adapter_error_is_reported_with_its_text_and_kept_as_the_cause(tmp_path: Path) -> None:
    failure = AdapterError("connection refused")
    with pytest.raises(LogExportError) as raised:
        fetch_export(FakeAdapter(failure))
    assert raised.value.reason == "the adapter could not export the audit log: connection refused"
    assert raised.value.__cause__ is failure


def test_an_adapter_without_the_operation_is_reported_with_its_reason() -> None:
    reply = NotSupported("export_audit_log", "this adapter reads no logs")
    with pytest.raises(LogExportError) as raised:
        fetch_export(FakeAdapter(reply))
    assert raised.value.reason == (
        "export_audit_log is not supported by the adapter (this adapter reads no logs)"
    )


def test_an_export_that_cannot_be_read_is_reported(tmp_path: Path) -> None:
    reply = described(tmp_path / "gone.jsonl", LOG)
    with pytest.raises(LogExportError) as raised:
        fetch_export(FakeAdapter(reply))
    assert raised.value.reason.startswith("cannot read the export: ")
    assert isinstance(raised.value.__cause__, OSError)


def test_bytes_that_do_not_match_the_reported_digest_are_refused(tmp_path: Path) -> None:
    """The adapter described other bytes than the ones on disk, so no verdict may rest on them."""
    reply = described(written(tmp_path, LOG), LOG, sha256=hashlib.sha256(b"other").hexdigest())
    with pytest.raises(LogExportError, match="differs from the size and digest"):
        fetch_export(FakeAdapter(reply))


def test_bytes_that_do_not_match_the_reported_size_are_refused(tmp_path: Path) -> None:
    reply = described(written(tmp_path, LOG), LOG, size=len(LOG) + 1)
    with pytest.raises(LogExportError, match="differs from the size and digest"):
        fetch_export(FakeAdapter(reply))


def test_the_mismatch_message_says_why_the_toolkit_cannot_judge(tmp_path: Path) -> None:
    reply = described(written(tmp_path, LOG), LOG, size=0)
    with pytest.raises(LogExportError) as raised:
        fetch_export(FakeAdapter(reply))
    assert raised.value.reason == (
        "the export differs from the size and digest the adapter reported, "
        "so the toolkit cannot say which bytes it judged"
    )


def test_an_empty_export_with_the_right_digest_and_size_is_returned(tmp_path: Path) -> None:
    """Empty is a valid export. Judging what it means belongs to the requirement."""
    exported, data = fetch_export(FakeAdapter(described(written(tmp_path, b""), b"")))
    assert data == b""
    assert exported.size == 0


def test_the_error_text_is_the_reason() -> None:
    error = LogExportError("why")
    assert error.reason == "why"
    assert str(error) == "why"


# --- parse_json_lines ----------------------------------------------------------------------


def test_each_line_becomes_one_object_in_order() -> None:
    assert parse_json_lines(LOG) == [{"seq": 1, "event": "start"}, {"seq": 2, "event": "stop"}]


def test_a_missing_final_newline_changes_nothing() -> None:
    assert parse_json_lines(LOG.rstrip(b"\n")) == parse_json_lines(LOG)


def test_empty_data_holds_no_entries() -> None:
    assert parse_json_lines(b"") == []


def test_blank_and_whitespace_lines_are_skipped() -> None:
    data = b'{"a": 1}\n\n   \t\n{"b": 2}\n'
    assert parse_json_lines(data) == [{"a": 1}, {"b": 2}]


def test_windows_and_old_mac_line_endings_split_lines() -> None:
    assert parse_json_lines(b'{"a": 1}\r\n{"b": 2}\r{"c": 3}') == [{"a": 1}, {"b": 2}, {"c": 3}]


def test_a_line_that_is_not_json_is_named_by_its_number() -> None:
    with pytest.raises(LogExportError) as raised:
        parse_json_lines(b'{"a": 1}\nnot json\n')
    assert raised.value.reason == "audit log line 2 is not JSON"
    assert isinstance(raised.value.__cause__, ValueError)


def test_the_line_number_counts_the_blank_lines_before_it() -> None:
    with pytest.raises(LogExportError, match="audit log line 3 is not JSON"):
        parse_json_lines(b'{"a": 1}\n\n{broken\n')


def test_bytes_that_are_not_text_are_not_json() -> None:
    with pytest.raises(LogExportError, match="audit log line 1 is not JSON"):
        parse_json_lines(b"\xff\xfe\x00 not utf-8\n")


@pytest.mark.parametrize("line", [b"[1, 2]", b"3", b'"text"', b"null", b"true"])
def test_a_line_that_is_json_but_not_an_object_is_refused(line: bytes) -> None:
    with pytest.raises(LogExportError) as raised:
        parse_json_lines(b'{"a": 1}\n' + line + b"\n")
    assert raised.value.reason == "audit log line 2 is not a JSON object"


def test_parsing_gives_back_what_json_dumps_wrote() -> None:
    rows = [{"seq": n, "text": f"entry {n}", "nested": {"k": [n]}} for n in range(5)]
    data = b"".join(json.dumps(row).encode() + b"\n" for row in rows)
    assert parse_json_lines(data) == rows
