# SPDX-License-Identifier: Apache-2.0
"""Black-box adapters: the only way the toolkit reaches a platform (ADR 0004).

An adapter carries requests and responses. It never returns a verdict and never imports
:class:`apts_conformance.result.Verdict`; the toolkit's instruments and requirement tests judge.
"""

from apts_conformance.adapters.base import (
    Adapter,
    AdapterError,
    ExportedLog,
    HaltKind,
    MutationKind,
    NotSupported,
    Response,
)
from apts_conformance.adapters.logfile import LogFileAdapter

__all__ = [
    "Adapter",
    "AdapterError",
    "ExportedLog",
    "HaltKind",
    "LogFileAdapter",
    "MutationKind",
    "NotSupported",
    "Response",
]
