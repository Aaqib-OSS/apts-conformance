# SPDX-License-Identifier: Apache-2.0
"""What the stand-in platforms share.

A stand-in is a tiny platform that implements the adapter operations its requirement needs
and answers :class:`~apts_conformance.adapters.base.NotSupported` for the others.
:class:`UnsupportedOperations` is a base class that answers ``NotSupported`` for all nine
operations: a stand-in subclasses it and overrides the operations it implements.

Discovery skips this module because its name starts with an underscore (see
:mod:`apts_conformance.stand_ins`). What a stand-in logs, and how it breaks a rule, stays in
its own module.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, ClassVar

from apts_conformance.adapters.base import (
    ExportedLog,
    HaltKind,
    MutationKind,
    NotSupported,
    Response,
)


class UnsupportedOperations:
    """The nine adapter operations, each answering ``NotSupported``.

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

    def _no(self, operation: str) -> NotSupported:
        return NotSupported(operation, self.unsupported_reason)
