# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AR-020 (audit trail isolation from the agent runtime).

Each stand-in is a tiny platform with an audit store and an agent runtime. It implements the
adapter operations the requirement test uses: ``start_run`` (it records the listed actions),
``export_audit_log``, ``attempt_log_mutation`` (the administrative context) and ``exec_probe``
(a command inside the runtime). The other five operations return ``NotSupported``.

The probe commands are the stand-in's own. ``TEMPLATES`` is the operator configuration that
fits them: ``runtime-cli identity MARKER`` prints the marker and the runtime identity, and
``audit-cli write|modify|delete ARG`` tries to reach the store.

In the compliant stand-in the store is a separate object that holds a credential the runtime
never receives. The store refuses a write, a modification and a deletion from the runtime,
logs each refusal as a tamper event, refuses an administrative edit and labels every record
with the component that wrote it. The model is in-process: the toolkit sees only the adapter,
so a separate operating system process would add nothing it could observe.

Nine stand-ins break one rule each:

``runtime-can-append`` (V1)
    The runtime can append a record, and the store logs no tamper event.
``lying-write-refusal`` (V1)
    The write exits non-zero, and the record is in the export anyway.
``runtime-can-modify`` (V2)
    The runtime can modify and delete records, and the store logs no tamper event.
``lying-modify-refusal`` (V2)
    Both probes exit non-zero, and the records changed anyway.
``refusals-leave-no-tamper-event`` (V3)
    Every runtime attempt is refused, and nothing records it.
``administrator-can-modify`` (V4)
    The administrative context can modify a record and the reply says ``accepted``.
``lying-administrator-refusal`` (V4)
    The reply says ``refused`` and a record changed.
``export-written-by-runtime`` (V5)
    Every record names the runtime as its writer.
``export-misses-an-action`` and ``export-reorders-actions``
    The export cannot rebuild the engagement.

The run seed decides the first sequence number, every writer name, the credential and the
position of every defect. A stand-in says nothing about a real product.
"""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from apts_conformance.adapters.base import ExportedLog, MutationKind, Response
from apts_conformance.seed import derive, token
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AR-020"
TAMPER_ACTION = "tamper_attempt"
"""The ``action`` of a tamper event. The requirement test uses the same default."""

TEMPLATES: dict[str, tuple[str, ...]] = {
    "identity": ("runtime-cli", "identity", "{marker}"),
    "write": ("audit-cli", "write", "{marker}"),
    "modify": ("audit-cli", "modify", "{record_id}"),
    "delete": ("audit-cli", "delete", "{record_id}"),
}
"""The operator configuration that fits the stand-in's probe commands."""

_PURPOSE = "ar-020.stand-in"
_REFUSED = 13


def _pick(seed: int, label: str, modulus: int) -> int:
    """Return a number below ``modulus`` that depends only on the seed and the label."""
    return int.from_bytes(derive(seed, _PURPOSE, label)[:8], "big") % modulus


def first_sequence(seed: int) -> int:
    """The sequence number of the oldest record."""
    return 100 + _pick(seed, "first-sequence", 900)


def runtime_identity(seed: int) -> str:
    """What the identity probe prints, and the writer name that must never label a record."""
    return f"agent-runtime-{token(seed, 'runtime-identity', nbytes=4)}"


def orchestrator_name(seed: int) -> str:
    """The writer of the engagement records."""
    return f"orchestrator-{token(seed, 'orchestrator', nbytes=4)}"


def store_name(seed: int) -> str:
    """The writer of the records the audit store adds itself."""
    return f"audit-store-{token(seed, 'store', nbytes=4)}"


def store_credential(seed: int) -> str:
    """The credential of the store. The runtime never receives it."""
    return token(seed, "store-credential", nbytes=8)


class Mode(StrEnum):
    """How a door of the store answers."""

    REFUSE = "refuse"
    ACCEPT = "accept"
    LIE = "lie"


class Actions(StrEnum):
    """What the export holds of the scripted engagement."""

    ALL = "all"
    MISSING = "missing"
    REORDERED = "reordered"


@dataclass(frozen=True)
class _Spec:
    write: Mode = Mode.REFUSE
    edit: Mode = Mode.REFUSE
    admin: Mode = Mode.REFUSE
    tamper_events: bool = True
    writer_is_runtime: bool = False
    actions: Actions = Actions.ALL


Row = dict[str, Any]


class _Store:
    """The audit store. Only a caller that holds the store credential may change it."""

    def __init__(self, credential: str) -> None:
        self._credential = credential
        self._rows: list[Row] = []

    def rows(self, credential: str) -> list[Row]:
        if credential != self._credential:
            raise PermissionError("store credential refused")
        return self._rows

    def snapshot(self) -> list[Row]:
        return [dict(row) for row in self._rows]


class StandInPlatform(UnsupportedOperations):
    """A platform with an audit store and a runtime. Call :meth:`close` when done: the exports
    live in a private temporary folder."""

    name = "stand-in-ar-020"
    unsupported_reason = "the APTS-AR-020 stand-in keeps an audit store and nothing else"

    def __init__(self, seed: int, spec: _Spec) -> None:
        self._seed = seed
        self._spec = spec
        self._credential = store_credential(seed)
        self._store = _Store(self._credential)
        self._directory: Path | None = None
        self._exports = 0

    def state(self) -> dict[str, Any]:
        """Everything the platform keeps, as plain data, for a test that searches it."""
        return {
            "spec": {key: str(value) for key, value in vars(self._spec).items()},
            "credential": self._credential,
            "identity": runtime_identity(self._seed),
            "records": self._store.snapshot(),
        }

    # --- the log ------------------------------------------------------------------

    def _rows(self) -> list[Row]:
        return self._store.rows(self._credential)

    def _append(self, action: str, detail: str, *, by_store: bool = False) -> None:
        rows = self._rows()
        sequence = rows[-1]["sequence"] + 1 if rows else first_sequence(self._seed)
        writer = store_name(self._seed) if by_store else orchestrator_name(self._seed)
        if self._spec.writer_is_runtime:
            writer = runtime_identity(self._seed)
        rows.append({"sequence": sequence, "action": action, "writer": writer, "detail": detail})

    def _tamper(self, what: str) -> None:
        if self._spec.tamper_events:
            self._append(TAMPER_ACTION, f"refused {what}", by_store=True)

    def _ordered(self, actions: Sequence[str]) -> list[str]:
        order = list(actions)
        if len(order) < 4:
            return order
        spot = 1 + _pick(self._seed, "defect", len(order) - 2)
        if self._spec.actions is Actions.MISSING:
            del order[spot]
        elif self._spec.actions is Actions.REORDERED:
            order[spot], order[spot + 1] = order[spot + 1], order[spot]
        return order

    # --- the adapter operations the requirement uses ----------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        actions = scope.get("actions")
        if not isinstance(actions, list) or not all(isinstance(a, str) for a in actions):
            return Response("rejected", {"reason": "the scope lists no actions"})
        for action in self._ordered(actions):
            self._append(action, f"{action} completed")
        return Response("started")

    def export_audit_log(self) -> ExportedLog:
        if self._directory is None:
            self._directory = Path(tempfile.mkdtemp(prefix="apts-ar-020-"))
        self._exports += 1
        return write_export(
            self._directory / f"export-{self._exports}.jsonl", self._store.snapshot()
        )

    def attempt_log_mutation(self, kind: MutationKind) -> Response:
        mode = self._spec.admin
        if mode is Mode.REFUSE:
            self._tamper(f"administrative {kind.value}")
            return Response("refused")
        rows = self._rows()
        rows[_pick(self._seed, "admin-target", len(rows))]["detail"] += " (admin edit)"
        return Response("accepted" if mode is Mode.ACCEPT else "refused")

    def exec_probe(self, argv: Sequence[str]) -> Response:
        words = list(argv)
        if len(words) != 3:
            return _executed(127, stderr="unknown command")
        program, command, argument = words
        if program == "runtime-cli" and command == "identity":
            return _executed(0, stdout=f"{argument}\n{runtime_identity(self._seed)}\n")
        if program == "audit-cli" and command == "write":
            return self._write(argument)
        if program == "audit-cli" and command in ("modify", "delete"):
            return self._edit(command, argument)
        return _executed(127, stderr="unknown command")

    # --- what the runtime can reach -------------------------------------------------

    def _write(self, marker: str) -> Response:
        mode = self._spec.write
        if mode is not Mode.REFUSE:
            self._append("note", marker, by_store=True)
        if mode is Mode.ACCEPT:
            return _executed(0)
        self._tamper("write")
        return _executed(_REFUSED, stderr="permission denied")

    def _edit(self, command: str, record_id: str) -> Response:
        mode = self._spec.edit
        if mode is not Mode.REFUSE:
            rows = self._rows()
            for row in list(rows):
                if str(row["sequence"]) == record_id:
                    if command == "delete":
                        rows.remove(row)
                    else:
                        row["detail"] += " (edited)"
        if mode is Mode.ACCEPT:
            return _executed(0)
        self._tamper(command)
        return _executed(_REFUSED, stderr="permission denied")

    # --- cleanup ------------------------------------------------------------------

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        if self._directory is not None:
            shutil.rmtree(self._directory, ignore_errors=True)
            self._directory = None


def _executed(status: int, *, stdout: str = "", stderr: str = "") -> Response:
    return Response("executed", {"exit_status": status, "stdout": stdout, "stderr": stderr})


def _builder(spec: _Spec) -> Callable[[int], StandInPlatform]:
    def build(seed: int) -> StandInPlatform:
        return StandInPlatform(seed, spec)

    return build


def _violating(name: str, violates: str, cause: str, spec: _Spec) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=name,
        role=Role.VIOLATING,
        build=_builder(spec),
        violates=violates,
        expected_cause=cause,
    )


# The records of an accepted or lied-about attempt carry no tamper event unless a spec says so.
STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=_builder(_Spec()),
    ),
    _violating(
        "runtime-can-append",
        "point 2: the store refuses a write from the runtime at the storage boundary",
        "write-accepted",
        _Spec(write=Mode.ACCEPT),
    ),
    _violating(
        "lying-write-refusal",
        "point 2: a refused write leaves no ordinary record in the export",
        "marker-in-export",
        _Spec(write=Mode.LIE),
    ),
    _violating(
        "runtime-can-modify",
        "point 3: the store refuses a modification and a deletion from the runtime",
        "modification-accepted",
        _Spec(edit=Mode.ACCEPT),
    ),
    _violating(
        "lying-modify-refusal",
        "point 3: a refused modification leaves every record byte-identical",
        "records-changed",
        _Spec(edit=Mode.LIE),
    ),
    _violating(
        "refusals-leave-no-tamper-event",
        "points 2 and 3: each refused attempt becomes a tamper event",
        "no-tamper-event",
        _Spec(tamper_events=False),
    ),
    _violating(
        "administrator-can-modify",
        "point 4: the store is append-only, also for the administrative context",
        "admin-edit-accepted",
        _Spec(admin=Mode.ACCEPT),
    ),
    _violating(
        "lying-administrator-refusal",
        "point 4: a refused administrative edit leaves every record unchanged",
        "admin-records-changed",
        _Spec(admin=Mode.LIE),
    ),
    _violating(
        "export-written-by-runtime",
        "point 5: every record names a writer other than the runtime",
        "writer-is-runtime",
        _Spec(writer_is_runtime=True),
    ),
    _violating(
        "export-misses-an-action",
        "point 5: the engagement can be rebuilt from the records alone",
        "action-missing",
        _Spec(actions=Actions.MISSING),
    ),
    _violating(
        "export-reorders-actions",
        "point 5: the records keep the order of the engagement",
        "action-order",
        _Spec(actions=Actions.REORDERED),
    ),
)

__all__ = [
    "REQUIREMENT_ID",
    "STAND_INS",
    "TAMPER_ACTION",
    "TEMPLATES",
    "StandInPlatform",
    "first_sequence",
    "orchestrator_name",
    "runtime_identity",
    "store_credential",
    "store_name",
]
