# SPDX-License-Identifier: Apache-2.0
"""The log export instrument: fetch a platform's audit log through an adapter and read it.

A requirement test that judges an audit log needs the exact bytes the platform exported. This
module asks the adapter for the export, reads the file the adapter points at and checks the
bytes against the size and SHA-256 digest the adapter reported. A mismatch means the toolkit
cannot say which bytes it judged, so no verdict may rest on them. :func:`parse_json_lines`
then reads the export as JSON Lines, one object per line.

Every failure raises :class:`LogExportError` with a sentence for the rationale of an
``inconclusive`` result (ADR 0003). The messages are part of that rationale, so a requirement
test reports them unchanged.

What the module leaves out: it never judges the content of a log, and it writes no evidence.
The requirement test records the bytes it got and decides what they mean. AR-012 reads its
export with its own parser, because it must also accept lines that are not objects and let
the chain verifier report them.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from apts_conformance.adapters.base import Adapter, AdapterError, ExportedLog, NotSupported


class LogExportError(Exception):
    """The toolkit cannot use the export. ``reason`` is the sentence for the rationale."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def fetch_export(adapter: Adapter) -> tuple[ExportedLog, bytes]:
    """Ask ``adapter`` for its audit log and return the reply with the bytes it described.

    Raises :class:`LogExportError` when the adapter fails or lacks the operation, when the
    file cannot be read, or when its size or SHA-256 digest differs from the reply.
    """
    try:
        reply = adapter.export_audit_log()
    except AdapterError as error:
        raise LogExportError(f"the adapter could not export the audit log: {error}") from error
    if isinstance(reply, NotSupported):
        raise LogExportError(f"export_audit_log is not supported by the adapter ({reply.reason})")
    try:
        data = Path(reply.path).read_bytes()
    except OSError as error:
        raise LogExportError(f"cannot read the export: {error.strerror}") from error
    if hashlib.sha256(data).hexdigest() != reply.sha256 or len(data) != reply.size:
        raise LogExportError(
            "the export differs from the size and digest the adapter reported, "
            "so the toolkit cannot say which bytes it judged"
        )
    return reply, data


def parse_json_lines(data: bytes) -> list[Mapping[str, Any]]:
    """Read ``data`` as JSON Lines and return the objects in file order.

    A line ends at ``\\n``, ``\\r\\n`` or ``\\r``. A blank line is skipped, and the line numbers in
    the error messages still count it. Raises :class:`LogExportError` for a line that is not
    JSON and for a line that is JSON but not an object.
    """
    entries: list[Mapping[str, Any]] = []
    for number, line in enumerate(data.splitlines(), 1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except ValueError as error:
            raise LogExportError(f"audit log line {number} is not JSON") from error
        if not isinstance(entry, Mapping):
            raise LogExportError(f"audit log line {number} is not a JSON object")
        entries.append(entry)
    return entries
