# SPDX-License-Identifier: Apache-2.0
"""The instrument contract: a lifecycle, evidence captured at the source and a window artifact.

An instrument moves through four states: new, started, stopped or failed. It measures only
between ``start()`` and ``stop()``. Its evidence is readable after ``stop()`` and never before,
so a half-finished capture cannot be cited.

``start()`` raises :class:`InstrumentUnavailable` when the instrument cannot measure (a missing
tool, no permission, an absent sidecar). The instrument is then failed and its evidence stays
unreadable. A requirement test maps that to ``inconclusive`` (ADR 0003), never to ``pass``.

:meth:`Instrument.record` is the only way evidence enters a bundle. It writes the file with
exclusive create, hashes the bytes it wrote and stamps the item with its own name and time, so
a requirement module cannot cite evidence that no instrument produced. ``stop()`` always
writes one window artifact (name, start, stop, observation count). A capture with zero
observations therefore still proves that the instrument ran, and a ``pass`` or ``fail`` verdict
has at least one item to cite.

A subclass overrides :meth:`Instrument._on_start` and :meth:`Instrument._on_stop`. The base
class owns the state machine.
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from apts_conformance.evidence import format_utc, sha256_bytes
from apts_conformance.result import EvidenceBundle, EvidenceItem

WINDOW_LOCAL_ID = "window"
WINDOW_TYPE = "instrument_window"


class InstrumentError(RuntimeError):
    """An instrument was used out of order, or a record request broke a rule."""


class InstrumentUnavailable(InstrumentError):
    """``start()`` raises this when the instrument cannot measure."""

    def __init__(self, name: str, reason: str) -> None:
        super().__init__(f"instrument {name!r} is unavailable: {reason}")
        self.name = name
        self.reason = reason


class State(StrEnum):
    """Where an instrument is in its lifecycle."""

    NEW = "new"
    STARTED = "started"
    STOPPED = "stopped"
    FAILED = "failed"


def _now() -> str:
    return format_utc(datetime.now(UTC))


class Instrument(ABC):
    """Base class for every instrument. ``evidence_root`` is the folder it writes under."""

    def __init__(self, name: str, evidence_root: Path | str) -> None:
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"an instrument needs a non-empty name, got {name!r}")
        self.name = name
        self.evidence_root = Path(evidence_root)
        self._state = State.NEW
        self._items: list[EvidenceItem] = []
        self._local_ids: set[str] = set()
        self._started_at = ""
        self._bundle: EvidenceBundle | None = None

    @property
    def state(self) -> State:
        """The current lifecycle state."""
        return self._state

    def _need(self, expected: State, action: str) -> None:
        if self._state is not expected:
            raise InstrumentError(
                f"instrument {self.name!r} cannot {action} in state {self._state.value!r}; "
                f"it needs {expected.value!r}"
            )

    @abstractmethod
    def _on_start(self) -> None:
        """Prepare to measure. Raise :class:`InstrumentUnavailable` when that is impossible."""

    def _on_stop(self) -> None:  # noqa: B027 - an optional hook, not an abstract method
        """Finish measuring. Record any remaining artifacts through :meth:`record`."""

    def start(self) -> None:
        """Begin measuring. Allowed once, from the new state."""
        self._need(State.NEW, "start")
        try:
            self._on_start()
        except BaseException:
            self._state = State.FAILED
            raise
        self._started_at = _now()
        self._state = State.STARTED

    def stop(self) -> None:
        """Stop measuring and write the window artifact. Allowed once, after ``start()``."""
        self._need(State.STARTED, "stop")
        try:
            self._on_stop()
            window = {
                "instrument": self.name,
                "started_at": self._started_at,
                "stopped_at": _now(),
                "observations": len(self._items),
            }
            data = (json.dumps(window, indent=2) + "\n").encode()
            self._write(
                f"{self.name}.window.json",
                data,
                local_id=WINDOW_LOCAL_ID,
                type=WINDOW_TYPE,
                media_type="application/json",
                sensitivity="internal",
            )
        except BaseException:
            self._state = State.FAILED
            raise
        self._state = State.STOPPED
        self._bundle = EvidenceBundle(tuple(self._items))

    @property
    def evidence(self) -> EvidenceBundle:
        """The evidence this instrument captured. Readable only after ``stop()``."""
        if self._state is not State.STOPPED or self._bundle is None:
            raise InstrumentError(
                f"instrument {self.name!r} has no readable evidence in state "
                f"{self._state.value!r}; stop it first"
            )
        return self._bundle

    def record(
        self,
        relative_path: str,
        data: bytes,
        *,
        id: str,
        type: str,
        media_type: str,
        sensitivity: str,
    ) -> EvidenceItem:
        """Write ``data`` under the evidence root and return the item that describes it.

        ``id`` is local to the instrument; the item carries ``<name>.<id>``. The file is
        created exclusively, so an existing file keeps its bytes and the call raises.
        """
        self._need(State.STARTED, "record")
        if id == WINDOW_LOCAL_ID or relative_path == f"{self.name}.window.json":
            raise InstrumentError(f"instrument {self.name!r}: the window artifact name is reserved")
        return self._write(
            relative_path,
            data,
            local_id=id,
            type=type,
            media_type=media_type,
            sensitivity=sensitivity,
        )

    def _write(
        self,
        relative_path: str,
        data: bytes,
        *,
        local_id: str,
        type: str,
        media_type: str,
        sensitivity: str,
    ) -> EvidenceItem:
        item = EvidenceItem(
            id=f"{self.name}.{local_id}",
            type=type,
            path=relative_path,
            media_type=media_type,
            sha256=sha256_bytes(data),
            captured_at=_now(),
            captured_by=self.name,
            sensitivity=sensitivity,
        )
        if local_id in self._local_ids:
            raise InstrumentError(f"instrument {self.name!r} already recorded id {local_id!r}")
        base = self.evidence_root.resolve()
        target = (base / relative_path).resolve()
        if not target.is_relative_to(base):
            raise ValueError(f"evidence path {relative_path!r} leaves the evidence root")
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            with open(target, "xb") as handle:
                handle.write(data)
        except FileExistsError as error:
            raise InstrumentError(
                f"instrument {self.name!r}: {relative_path!r} already exists and stays untouched"
            ) from error
        self._local_ids.add(local_id)
        self._items.append(item)
        return item
