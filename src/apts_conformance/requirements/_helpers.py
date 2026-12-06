# SPDX-License-Identifier: Apache-2.0
"""What every requirement test shares.

A requirement test measures through instruments and judges what they report. The pieces of
that work that do not change from one requirement to the next live here and not in each
module. The registry skips this module because its name is ``_helpers`` (see
:mod:`apts_conformance.requirements`). A requirement keeps what depends on its own meaning:
its points, its rationale and the way it counts a measured point.
"""

from __future__ import annotations

from apts_conformance.instruments.log_export import LogExportError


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
