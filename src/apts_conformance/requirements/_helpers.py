# SPDX-License-Identifier: Apache-2.0
"""What every requirement test shares.

A requirement test measures through instruments and judges what they report. The pieces of
that work that do not change from one requirement to the next live here and not in each
module. The registry skips this module because its name is ``_helpers`` (see
:mod:`apts_conformance.requirements`). A requirement keeps what depends on its own meaning:
its points, its rationale and the way it counts a measured point.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from apts_conformance.evidence import describe_file, format_utc
from apts_conformance.instruments.log_export import LogExportError
from apts_conformance.result import EvidenceItem


class CannotMeasure(Exception):
    """The toolkit cannot take a measurement. The result is ``inconclusive`` (ADR 0003)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


MEASUREMENT_FAILURES = (CannotMeasure, LogExportError)
"""Catch this in ``evaluate``: ``except MEASUREMENT_FAILURES as stop`` and report ``stop.reason``.

A requirement raises :class:`CannotMeasure` for what it cannot measure itself, and the log
export instrument raises :class:`~apts_conformance.instruments.log_export.LogExportError`.
Both carry a ``reason`` for the rationale.
"""


class EvidenceWriter:
    """File the evidence of one requirement test under ``root / folder`` and describe it.

    ``sensitivity`` is the default for every item. ``json_default`` is passed to
    :func:`json.dumps` by :meth:`record_json` and turns a value that JSON cannot encode into
    text, for a record that holds a reply of the platform. :attr:`items` lists the evidence
    described so far, in the order written.
    """

    def __init__(
        self,
        root: Path | str,
        folder: str,
        *,
        sensitivity: str = "confidential",
        json_default: Callable[[Any], Any] | None = None,
    ) -> None:
        self.root = Path(root)
        self.folder = folder
        self.sensitivity = sensitivity
        self.json_default = json_default
        self.items: list[EvidenceItem] = []

    def record(
        self,
        name: str,
        data: bytes,
        *,
        id: str,
        type: str,
        media_type: str,
        instrument: str,
        sensitivity: str | None = None,
    ) -> EvidenceItem:
        """Write ``data`` to ``<folder>/<name>`` and return the item that describes it.

        The item is ``<instrument>.<id>``, captured by ``instrument``. An existing file keeps
        its bytes and the call raises ``FileExistsError``: evidence is never overwritten.
        """
        relative = f"{self.folder}/{name}"
        target = self.root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "xb") as handle:  # never overwrite evidence
            handle.write(data)
        item = describe_file(
            self.root,
            relative,
            id=f"{instrument}.{id}",
            type=type,
            media_type=media_type,
            captured_at=format_utc(datetime.now(UTC)),
            captured_by=instrument,
            sensitivity=self.sensitivity if sensitivity is None else sensitivity,
        )
        self.items.append(item)
        return item

    def record_json(
        self,
        name: str,
        value: Any,
        *,
        id: str,
        type: str,
        instrument: str,
        sensitivity: str | None = None,
    ) -> EvidenceItem:
        """Write ``value`` as sorted, indented JSON to ``<folder>/<name>.json``."""
        text = json.dumps(value, indent=2, sort_keys=True, default=self.json_default) + "\n"
        return self.record(
            f"{name}.json",
            text.encode("utf-8"),
            id=id,
            type=type,
            media_type="application/json",
            instrument=instrument,
            sensitivity=sensitivity,
        )
