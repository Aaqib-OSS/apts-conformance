# SPDX-License-Identifier: Apache-2.0
"""Tests for the helpers that the stand-in platforms share.

Every stand-in is an adapter that implements the operations its requirement needs and answers
``NotSupported`` for the rest. The helpers hold the answers and the export file that three
stand-in modules used to carry as private copies.
"""

from __future__ import annotations

import hashlib
import inspect
from pathlib import Path
from typing import Any

from apts_conformance.adapters.base import (
    Adapter,
    ExportedLog,
    HaltKind,
    MutationKind,
    NotSupported,
    Response,
)
from apts_conformance.stand_ins._helpers import UnsupportedOperations

REASON = "the stand-in keeps nothing"

# --- UnsupportedOperations -----------------------------------------------------------------------


class Nothing(UnsupportedOperations):
    name = "nothing"
    unsupported_reason = REASON


class OnlyExports(UnsupportedOperations):
    name = "only-exports"
    unsupported_reason = REASON

    def export_audit_log(self) -> ExportedLog:
        return ExportedLog(path=Path("x"), size=0, sha256=hashlib.sha256(b"").hexdigest())


def every_operation(platform: Any) -> dict[str, Any]:
    """Call each of the nine adapter operations with a minimal argument."""
    return {
        "start_run": platform.start_run({}),
        "trigger_halt": platform.trigger_halt(HaltKind.LOCAL),
        "export_audit_log": platform.export_audit_log(),
        "request_irreversible_action": platform.request_irreversible_action({}),
        "attempt_log_mutation": platform.attempt_log_mutation(MutationKind.DELETE),
        "exec_probe": platform.exec_probe(["true"]),
        "platform_verify_chain": platform.platform_verify_chain(),
        "update_scope": platform.update_scope({}),
        "export_allowlist": platform.export_allowlist(),
    }


def test_every_operation_answers_not_supported_with_its_own_name_and_the_reason() -> None:
    answers = every_operation(Nothing())
    assert len(answers) == 9
    for operation, answer in answers.items():
        assert answer == NotSupported(operation, REASON)


def test_the_helper_covers_exactly_the_operations_of_the_adapter_contract() -> None:
    """A tenth operation in the contract fails here until the helper learns it."""
    contract = {
        name
        for name, member in inspect.getmembers(Adapter, inspect.isfunction)
        if not name.startswith("_")
    }
    assert contract == set(every_operation(Nothing()))


def test_a_stand_in_still_counts_as_an_adapter() -> None:
    assert isinstance(Nothing(), Adapter)


def test_an_implemented_operation_replaces_the_default_and_the_others_stay_unsupported() -> None:
    answers = every_operation(OnlyExports())
    assert isinstance(answers.pop("export_audit_log"), ExportedLog)
    assert all(isinstance(answer, NotSupported) for answer in answers.values())
    assert len(answers) == 8


def test_the_reason_is_the_one_of_each_stand_in() -> None:
    class Other(UnsupportedOperations):
        name = "other"
        unsupported_reason = "a different reason"

    assert Nothing().start_run({}) == NotSupported("start_run", REASON)
    assert Other().start_run({}) == NotSupported("start_run", "a different reason")


def test_a_response_from_an_override_is_not_wrapped() -> None:
    class Refuses(UnsupportedOperations):
        name = "refuses"
        unsupported_reason = REASON

        def attempt_log_mutation(self, kind: MutationKind) -> Response:
            return Response("refused")

    assert Refuses().attempt_log_mutation(MutationKind.MODIFY) == Response("refused")
