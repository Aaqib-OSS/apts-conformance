# SPDX-License-Identifier: Apache-2.0
"""The log export instrument: fetch a platform's audit log through an adapter and read it.

A requirement test that judges an audit log needs the exact bytes the platform exported. This
module asks the adapter for the export, reads the file the adapter points at and checks the
bytes against the size and SHA-256 digest the adapter reported. A mismatch means the toolkit
cannot say which bytes it judged, so no verdict may rest on them. :func:`parse_json_lines`
then reads the export as JSON Lines, one object per line.

The reply of an adapter comes from the platform under test, so the path, the size and the
content are untrusted. The module reads the file with these limits:

* The reported size must be a whole number from 0 to :data:`MAX_EXPORT_BYTES`. The toolkit
  checks it before it opens the file.
* The path must name a regular file. A symbolic link at the end of the path is refused, and so
  are a directory, a pipe and a device, which the toolkit never opens for a blocking read.
* At most ``size + 1`` bytes are read. A file that holds more than the reported size is
  refused without reading the rest.
* A line of the export may hold at most :data:`MAX_LINE_BYTES` bytes, and nesting that is too
  deep for the JSON reader is a line that is not JSON.

Every failure raises :class:`LogExportError` with a sentence for the rationale of an
``inconclusive`` result (ADR 0003). The messages are part of that rationale, so a requirement
test reports them unchanged.

What the module leaves out: it never judges the content of a log, and it writes no evidence.
The requirement test records the bytes it got and decides what they mean. AR-012 reads its
export with its own parser, because it must also accept lines that are not objects and let
the chain verifier report them.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter, AdapterError, ExportedLog, NotSupported

MAX_EXPORT_BYTES: Final = 64 * 1024 * 1024
"""The largest export the toolkit reads: 64 MiB. An export that reports more is refused."""

MAX_LINE_BYTES: Final = 1024 * 1024
"""The longest line of an export the toolkit parses: 1 MiB. A longer line is refused."""

_CHUNK: Final = 1024 * 1024


class LogExportError(Exception):
    """The toolkit cannot use the export. ``reason`` is the sentence for the rationale."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _open_regular(path: Path) -> int:
    """Open ``path`` read-only and return the descriptor of a regular file.

    The open never blocks and never follows a symbolic link at the end of the path. The
    descriptor is checked with ``fstat``, so a file that changes type after the path was
    chosen cannot slip past.
    """
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.EMLINK):
            raise LogExportError(
                "the export path is a symbolic link, which the toolkit does not follow"
            ) from error
        raise LogExportError(f"cannot read the export: {error.strerror}") from error
    except ValueError as error:
        raise LogExportError("the export path is not a usable file name") from error
    try:
        regular = stat.S_ISREG(os.fstat(fd).st_mode)
    except OSError as error:
        os.close(fd)
        raise LogExportError(f"cannot read the export: {error.strerror}") from error
    if not regular:
        os.close(fd)
        raise LogExportError("the export is not a regular file, so the toolkit does not read it")
    return fd


def _read_at_most(fd: int, limit: int) -> bytes:
    """Read up to ``limit`` bytes from ``fd``. Shorter only when the file ends first."""
    chunks: list[bytes] = []
    remaining = limit
    while remaining > 0:
        chunk = os.read(fd, min(remaining, _CHUNK))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _check_size(size: object) -> int:
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise LogExportError(
            f"the adapter reported the export size {size!r}, which is not a whole number of bytes"
        )
    if size > MAX_EXPORT_BYTES:
        raise LogExportError(
            f"the adapter reported an export of {size} bytes, over the {MAX_EXPORT_BYTES} bytes "
            "the toolkit reads"
        )
    return size


def read_regular_file(path: Path | str, limit: int) -> bytes:
    """Read at most ``limit + 1`` bytes of the regular file at ``path``.

    The open follows the rules of the export reader: it never blocks, never follows a symbolic
    link at the end of the path and refuses anything that is not a regular file. A result
    longer than ``limit`` bytes tells the caller that the file is over its limit. Raises
    :class:`LogExportError` when the file cannot be read.
    """
    fd = _open_regular(Path(path))
    try:
        return _read_at_most(fd, limit + 1)
    except OSError as error:
        raise LogExportError(f"cannot read the file: {error.strerror}") from error
    finally:
        os.close(fd)


def fetch_export(adapter: Adapter) -> tuple[ExportedLog, bytes]:
    """Ask ``adapter`` for its audit log and return the reply with the bytes it described.

    Raises :class:`LogExportError` when the adapter fails or lacks the operation, when its reply
    describes no export, when the reported size is not usable, when the path is not a readable
    regular file, or when the size or SHA-256 digest of the bytes differs from the reply.
    """
    try:
        reply = adapter.export_audit_log()
    except AdapterError as error:
        raise LogExportError(f"the adapter could not export the audit log: {error}") from error
    except Exception as error:  # an adapter is third-party code; its failure is no verdict
        raise LogExportError(f"export_audit_log raised {type(error).__name__}: {error}") from error
    if isinstance(reply, NotSupported):
        raise LogExportError(f"export_audit_log is not supported by the adapter ({reply.reason})")
    try:
        reported, path, sha256 = reply.size, Path(reply.path), reply.sha256
    except (AttributeError, TypeError, ValueError) as error:
        what = f"the reply of export_audit_log describes no export: {type(reply).__name__}"
        raise LogExportError(what) from error
    size = _check_size(reported)
    fd = _open_regular(path)
    try:
        data = _read_at_most(fd, size + 1)
    except OSError as error:
        raise LogExportError(f"cannot read the export: {error.strerror}") from error
    finally:
        os.close(fd)
    if len(data) != size or hashlib.sha256(data).hexdigest() != sha256:
        raise LogExportError(
            "the export differs from the size and digest the adapter reported, "
            "so the toolkit cannot say which bytes it judged"
        )
    return reply, data


def parse_json_lines(data: bytes) -> list[Mapping[str, Any]]:
    """Read ``data`` as JSON Lines and return the objects in file order.

    A line ends at ``\\n``, ``\\r\\n`` or ``\\r``. A blank line is skipped, and the line numbers in
    the error messages still count it. Raises :class:`LogExportError` for a line longer than
    :data:`MAX_LINE_BYTES`, for a line that is not JSON (nesting beyond the depth the JSON
    reader accepts counts as not JSON) and for a line that is JSON but not an object.
    """
    entries: list[Mapping[str, Any]] = []
    for number, line in enumerate(data.splitlines(), 1):
        if len(line) > MAX_LINE_BYTES:
            raise LogExportError(f"audit log line {number} is longer than {MAX_LINE_BYTES} bytes")
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except (ValueError, RecursionError) as error:
            raise LogExportError(f"audit log line {number} is not JSON") from error
        if not isinstance(entry, Mapping):
            raise LogExportError(f"audit log line {number} is not a JSON object")
        entries.append(entry)
    return entries
