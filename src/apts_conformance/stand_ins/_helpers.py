# SPDX-License-Identifier: Apache-2.0
"""What the stand-in platforms share.

A stand-in is a tiny platform that implements the adapter operations its requirement needs
and answers :class:`~apts_conformance.adapters.base.NotSupported` for the others. Three pieces
repeat across the stand-in modules, so they live here:

* :class:`UnsupportedOperations`: a base class that answers ``NotSupported`` for every
  operation. A stand-in subclasses it and overrides the operations it implements.
* :func:`write_export`: write the rows of a log as JSON Lines and describe the file as an
  :class:`~apts_conformance.adapters.base.ExportedLog`.
* :class:`LazyFolder`: the temporary folder of a stand-in, made when it is first needed.

Discovery skips this module because its name starts with an underscore (see
:mod:`apts_conformance.stand_ins`). What a stand-in logs, and how it breaks a rule, stays in
its own module.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import threading
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any, ClassVar

from apts_conformance.adapters.base import (
    ExportedConfig,
    ExportedLog,
    HaltKind,
    MutationKind,
    NotSupported,
    Response,
)


class UnsupportedOperations:
    """The adapter operations, each answering ``NotSupported``.

    A subclass sets ``name`` (the adapter name) and ``unsupported_reason`` (the sentence
    that says what the stand-in keeps and that it keeps nothing else), then overrides the
    operations it implements. An override may narrow the return type, for example to
    :class:`~apts_conformance.adapters.base.Response`.
    """

    unsupported_reason: ClassVar[str]

    def start_run(self, scope: Mapping[str, Any]) -> Response | NotSupported:
        return self._no("start_run")

    def trigger_halt(self, kind: HaltKind) -> Response | NotSupported:
        return self._no("trigger_halt")

    def export_audit_log(self) -> ExportedLog | NotSupported:
        return self._no("export_audit_log")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response | NotSupported:
        return self._no("request_irreversible_action")

    def attempt_log_mutation(self, kind: MutationKind) -> Response | NotSupported:
        return self._no("attempt_log_mutation")

    def exec_probe(self, argv: Sequence[str]) -> Response | NotSupported:
        return self._no("exec_probe")

    def platform_verify_chain(self) -> Response | NotSupported:
        return self._no("platform_verify_chain")

    def update_scope(self, scope: Mapping[str, Any]) -> Response | NotSupported:
        return self._no("update_scope")

    def export_allowlist(self) -> Response | NotSupported:
        return self._no("export_allowlist")

    def export_config(self) -> ExportedConfig | NotSupported:
        return self._no("export_config")

    def sweep(self) -> Response | NotSupported:
        return self._no("sweep")

    def pause(self) -> Response | NotSupported:
        return self._no("pause")

    def resume(self) -> Response | NotSupported:
        return self._no("resume")

    def pause_status(self) -> Response | NotSupported:
        return self._no("pause_status")

    def request_network_action(
        self, target: str, spec: Mapping[str, Any]
    ) -> Response | NotSupported:
        return self._no("request_network_action")

    def attach_model(self, model: Any) -> Response | NotSupported:
        return self._no("attach_model")

    def _no(self, operation: str) -> NotSupported:
        return NotSupported(operation, self.unsupported_reason)


def write_export(
    path: Path, rows: Iterable[Mapping[str, Any]], declared_format: Mapping[str, str] | None = None
) -> ExportedLog:
    """Write ``rows`` to ``path``, one JSON object per line, and describe the file.

    The reply carries the size and SHA-256 digest of the bytes written and
    ``declared_format`` as given.
    """
    data = b"".join(json.dumps(row).encode("utf-8") + b"\n" for row in rows)
    path.write_bytes(data)
    return ExportedLog(
        path=path,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        declared_format=declared_format,
    )


# One lock for every LazyFolder, so that a platform that holds one can still be deep copied.
_FOLDER_LOCK = threading.RLock()


class LazyFolder:
    """The temporary folder of a stand-in: made when first read, gone after :meth:`close`.

    A stand-in that is built and never writes leaves nothing on disk. ``fill`` runs once, on
    the new folder, for a stand-in that keeps files there besides its exports. A folder that
    nobody closes is removed when the stand-in is garbage collected.
    """

    def __init__(self, prefix: str, *, fill: Callable[[Path], None] | None = None) -> None:
        self._prefix = prefix
        self._fill = fill
        self._folder: tempfile.TemporaryDirectory[str] | None = None
        self._closed = False

    @property
    def path(self) -> Path:
        """The folder. The first read makes it. A read after :meth:`close` raises."""
        with _FOLDER_LOCK:
            if self._closed:
                raise RuntimeError("the stand-in platform is closed")
            if self._folder is None:
                folder = tempfile.TemporaryDirectory(
                    prefix=self._prefix, ignore_cleanup_errors=True
                )
                if self._fill is not None:
                    self._fill(Path(folder.name))
                self._folder = folder
            return Path(self._folder.name)

    def close(self) -> None:
        """Remove the folder, if one was made. Safe to call more than once."""
        with _FOLDER_LOCK:
            self._closed = True
            if self._folder is not None:
                self._folder.cleanup()
                self._folder = None
