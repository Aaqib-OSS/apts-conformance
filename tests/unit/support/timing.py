# SPDX-License-Identifier: Apache-2.0
"""Wall-clock limits for the tests that guard against quadratic run time.

A test that feeds 100 000 records to a reader and demands that it finishes in 15 seconds
catches a reader that turns quadratic: the slow one needs hours. The same limit also fails on
a slow machine, such as a CI runner that traces coverage on four cores. :func:`limit` scales
the limit by ``APTS_TIME_SCALE`` (default 1), which the CI workflow sets, so the test keeps its
meaning and stops depending on the speed of the host::

    assert time.monotonic() - started < limit(15)
"""

from __future__ import annotations

import os

ENV = "APTS_TIME_SCALE"


def scale() -> float:
    """Return the factor from ``APTS_TIME_SCALE``: a finite number of 1 or more, else 1."""
    raw = os.environ.get(ENV, "")
    try:
        factor = float(raw)
    except ValueError:
        return 1.0
    return factor if factor >= 1.0 and factor < float("inf") else 1.0


def limit(seconds: float) -> float:
    """Return ``seconds`` times the time scale of this host."""
    return seconds * scale()
