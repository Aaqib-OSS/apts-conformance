# SPDX-License-Identifier: Apache-2.0
"""Tests for the log export instrument: fetch an export through an adapter, check it, parse it.

Three requirement tests (AR-010, AR-012 and HO-010) judge the platform's audit log from the
bytes this module returns. The tests below pin the messages those tests put into a rationale,
because a changed message is a changed result.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported
from apts_conformance.adapters.logfile import LogFileAdapter
from apts_conformance.instruments import log_export
from apts_conformance.instruments.log_export import (
    MAX_EXPORT_BYTES,
    MAX_LINE_BYTES,
    LogExportError,
    fetch_export,
    parse_json_lines,
    read_regular_file,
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


@pytest.mark.parametrize("failure", [RuntimeError("boom"), OSError("boom"), KeyError("boom")])
def test_any_other_fault_of_the_adapter_is_reported_too(failure: Exception) -> None:
    """An adapter is third-party code: its failure is a missing export, never a crash."""
    with pytest.raises(LogExportError) as raised:
        fetch_export(FakeAdapter(failure))
    assert raised.value.reason == f"export_audit_log raised {type(failure).__name__}: {failure}"
    assert raised.value.__cause__ is failure


@pytest.mark.parametrize("reply", [None, {}, "export.jsonl"])
def test_a_reply_that_describes_no_export_is_reported(reply: Any) -> None:
    with pytest.raises(LogExportError) as raised:
        fetch_export(FakeAdapter(reply))
    assert "describes no export" in raised.value.reason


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


# --- fetch_export: what the platform controls ------------------------------------------------
#
# The path, the size and the bytes of an export come from the platform under test. A platform
# that points at a pipe, a link or a huge file must make the toolkit report that it cannot
# measure, and must never hang it or fill its memory.

TIMER_S = 5.0


def open_descriptors() -> int:
    return len(os.listdir("/proc/self/fd"))


def bounded(call: Callable[[], object]) -> BaseException | None:
    """Run ``call`` on a thread and return what it raised. Fail the test when it hangs."""
    outcome: list[BaseException | None] = []

    def work() -> None:
        try:
            call()
        except BaseException as error:
            outcome.append(error)
        else:
            outcome.append(None)

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(TIMER_S)
    assert not thread.is_alive(), f"the call did not return within {TIMER_S} s"
    return outcome[0]


def refused(adapter: Any) -> LogExportError:
    error = bounded(lambda: fetch_export(adapter))
    assert isinstance(error, LogExportError), f"expected LogExportError, got {error!r}"
    return error


def test_a_named_pipe_is_refused_without_blocking(tmp_path: Path) -> None:
    pipe = tmp_path / "export.fifo"
    os.mkfifo(pipe)
    error = refused(FakeAdapter(described(pipe, b"")))
    assert "not a regular file" in error.reason


def test_a_named_pipe_with_a_writer_attached_is_refused_without_blocking(tmp_path: Path) -> None:
    """A read on this pipe would block for ever. The toolkit must not issue one."""
    pipe = tmp_path / "export.fifo"
    os.mkfifo(pipe)
    writer = os.open(pipe, os.O_RDWR | os.O_NONBLOCK)
    try:
        error = refused(FakeAdapter(described(pipe, b"x" * 10)))
    finally:
        os.close(writer)
    assert "not a regular file" in error.reason


def test_a_directory_is_refused(tmp_path: Path) -> None:
    assert "not a regular file" in refused(FakeAdapter(described(tmp_path, b""))).reason


@pytest.mark.skipif(not Path("/dev/zero").exists(), reason="needs a character device")
def test_a_device_is_refused_before_any_read() -> None:
    reply = ExportedLog(path=Path("/dev/zero"), size=16, sha256=hashlib.sha256(b"").hexdigest())
    assert "not a regular file" in refused(FakeAdapter(reply)).reason


def test_a_symbolic_link_is_refused_even_when_its_target_matches(tmp_path: Path) -> None:
    target = written(tmp_path)
    link = tmp_path / "export-link.jsonl"
    link.symlink_to(target)
    error = refused(FakeAdapter(described(link, LOG)))
    assert "symbolic link" in error.reason


def test_a_link_in_a_directory_of_the_path_is_not_the_export_being_a_link(tmp_path: Path) -> None:
    """Only the last part of the path is refused when it is a link: the export file is real."""
    real = tmp_path / "real"
    real.mkdir()
    (real / "export.jsonl").write_bytes(LOG)
    (tmp_path / "alias").symlink_to(real, target_is_directory=True)
    exported, data = fetch_export(FakeAdapter(described(tmp_path / "alias" / "export.jsonl", LOG)))
    assert data == LOG and exported.size == len(LOG)


def test_a_file_larger_than_the_reported_size_is_refused(tmp_path: Path) -> None:
    path = written(tmp_path, LOG)
    reply = described(path, LOG, size=len(LOG) - 1, sha256=hashlib.sha256(LOG[:-1]).hexdigest())
    assert "differs from the size and digest" in refused(FakeAdapter(reply)).reason


def test_the_toolkit_reads_one_byte_more_than_the_reported_size_and_no_more(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    big = b"x" * 5000
    path = written(tmp_path, big)
    reads: list[int] = []
    real_read = os.read

    def spy(fd: int, n: int) -> bytes:
        chunk = real_read(fd, n)
        reads.append(len(chunk))
        return chunk

    monkeypatch.setattr(os, "read", spy)
    reply = described(path, big, size=10, sha256=hashlib.sha256(big[:10]).hexdigest())
    with pytest.raises(LogExportError, match="differs from the size and digest"):
        fetch_export(FakeAdapter(reply))
    assert sum(reads) == 11


def test_a_file_that_grows_after_it_was_opened_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = written(tmp_path, LOG)
    real_open = os.open

    def growing_open(target: Any, flags: int, *rest: Any) -> int:
        fd = real_open(target, flags, *rest)
        with open(path, "ab") as handle:
            handle.write(b"appended after the open\n")
        return fd

    monkeypatch.setattr(os, "open", growing_open)
    with pytest.raises(LogExportError, match="differs from the size and digest"):
        fetch_export(FakeAdapter(described(path, LOG)))


def test_a_large_file_is_read_in_several_chunks_and_put_back_together(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = bytes(range(256)) * 40
    monkeypatch.setattr(log_export, "_CHUNK", 1000)
    exported, got = fetch_export(FakeAdapter(described(written(tmp_path, data), data)))
    assert got == data and exported.size == len(data)


def test_a_reported_size_over_the_limit_is_refused_before_the_file_is_opened(
    tmp_path: Path,
) -> None:
    reply = ExportedLog(path=tmp_path / "never-opened", size=MAX_EXPORT_BYTES + 1, sha256="0" * 64)
    error = refused(FakeAdapter(reply))
    assert error.reason == (
        f"the adapter reported an export of {MAX_EXPORT_BYTES + 1} bytes, over the "
        f"{MAX_EXPORT_BYTES} bytes the toolkit reads"
    )


def test_the_limit_itself_is_allowed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = b"0123456789"
    monkeypatch.setattr(log_export, "MAX_EXPORT_BYTES", len(data))
    path = written(tmp_path, data)
    exported, got = fetch_export(FakeAdapter(described(path, data)))
    assert got == data
    with pytest.raises(LogExportError, match="over the 10 bytes"):
        fetch_export(FakeAdapter(described(path, data, size=len(data) + 1)))


@pytest.mark.parametrize("size", [-1, 3.5, "7", None, True])
def test_a_reported_size_that_is_not_a_whole_number_is_refused(tmp_path: Path, size: Any) -> None:
    reply = described(written(tmp_path), LOG, size=size)
    error = refused(FakeAdapter(reply))
    assert error.reason == (
        f"the adapter reported the export size {size!r}, which is not a whole number of bytes"
    )


def test_a_path_with_a_null_byte_is_not_a_crash() -> None:
    reply = ExportedLog(path=Path("bad\x00name"), size=0, sha256=hashlib.sha256(b"").hexdigest())
    assert "not a usable file name" in refused(FakeAdapter(reply)).reason


def fail_on_the_export_descriptor(
    monkeypatch: pytest.MonkeyPatch, function: str, error: OSError
) -> None:
    """Make ``os.<function>`` raise ``error`` for the descriptor the export was opened on only."""
    opened: list[int] = []
    real_open = os.open
    real = getattr(os, function)

    def spy_open(target: Any, flags: int, *rest: Any) -> int:
        fd = real_open(target, flags, *rest)
        opened.append(fd)
        return fd

    def failing(fd: int, *rest: Any) -> Any:
        if fd in opened:
            raise error
        return real(fd, *rest)

    monkeypatch.setattr(os, "open", spy_open)
    monkeypatch.setattr(os, function, failing)


@pytest.mark.skipif(not Path("/proc/self/fd").is_dir(), reason="counts descriptors through /proc")
@pytest.mark.parametrize("function", ["fstat", "read"])
def test_an_os_error_while_the_export_is_checked_or_read_is_reported_and_closes_the_file(
    function: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = written(tmp_path)
    fail_on_the_export_descriptor(monkeypatch, function, OSError(errno.EIO, "Input/output error"))
    before = open_descriptors()
    error = refused(FakeAdapter(described(path, LOG)))
    assert error.reason == "cannot read the export: Input/output error"
    assert open_descriptors() == before


@pytest.mark.skipif(not Path("/proc/self/fd").is_dir(), reason="counts descriptors through /proc")
def test_no_descriptor_stays_open_after_a_refusal_or_a_read(tmp_path: Path) -> None:
    good = described(written(tmp_path), LOG)
    pipe = tmp_path / "export.fifo"
    os.mkfifo(pipe)
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "export.jsonl")
    cases = [
        good,
        described(pipe, b""),
        described(tmp_path, b""),
        described(link, LOG),
        described(tmp_path / "export.jsonl", LOG, size=len(LOG) + 1),
    ]
    before = open_descriptors()
    for reply in cases:
        bounded(lambda reply=reply: fetch_export(FakeAdapter(reply)))
    assert open_descriptors() == before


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


# --- parse_json_lines: what the platform controls --------------------------------------------


def test_nesting_too_deep_for_the_json_reader_is_not_json_and_not_a_crash() -> None:
    """``json.loads`` raises ``RecursionError`` here, which must not escape the instrument."""
    data = b'{"a": 1}\n' + b"[" * 100_000 + b"\n"
    with pytest.raises(LogExportError) as raised:
        parse_json_lines(data)
    assert raised.value.reason == "audit log line 2 is not JSON"
    assert isinstance(raised.value.__cause__, RecursionError)


def test_a_line_over_the_limit_is_refused_before_it_is_parsed() -> None:
    long_line = b'{"k": "' + b"a" * MAX_LINE_BYTES + b'"}'
    assert len(long_line) > MAX_LINE_BYTES
    with pytest.raises(LogExportError) as raised:
        parse_json_lines(b'{"a": 1}\n' + long_line + b"\n")
    assert raised.value.reason == f"audit log line 2 is longer than {MAX_LINE_BYTES} bytes"


def test_a_long_line_that_is_not_json_is_refused_for_its_length_first() -> None:
    """The cap comes before the parser, so a huge line never reaches ``json.loads``."""
    with pytest.raises(LogExportError, match="is longer than"):
        parse_json_lines(b"x" * (MAX_LINE_BYTES + 1))


def test_a_line_of_exactly_the_limit_is_parsed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(log_export, "MAX_LINE_BYTES", 20)
    exact = b'{"k": "' + b"a" * 11 + b'"}'
    assert len(exact) == 20
    assert parse_json_lines(exact) == [{"k": "a" * 11}]
    with pytest.raises(LogExportError, match="line 1 is longer than 20 bytes"):
        parse_json_lines(exact + b" ")


def test_a_long_blank_line_is_refused_too() -> None:
    with pytest.raises(LogExportError, match="is longer than"):
        parse_json_lines(b" " * (MAX_LINE_BYTES + 1))


def test_the_limit_counts_each_line_alone_not_the_whole_export() -> None:
    line = b'{"k": "' + b"a" * (MAX_LINE_BYTES // 2) + b'"}\n'
    assert len(parse_json_lines(line * 5)) == 5


def test_read_regular_file_returns_one_byte_past_the_limit_and_refuses_links(
    tmp_path: Path,
) -> None:
    """APTS-HO-008: the dump reader keeps the export reader's rules."""
    target = tmp_path / "file.bin"
    target.write_bytes(b"0123456789")
    assert read_regular_file(target, 10) == b"0123456789"
    assert len(read_regular_file(target, 4)) == 5
    link = tmp_path / "link.bin"
    link.symlink_to(target)
    with pytest.raises(LogExportError, match="symbolic link"):
        read_regular_file(link, 10)
    with pytest.raises(LogExportError, match="not a regular file"):
        read_regular_file(tmp_path, 10)
