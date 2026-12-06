# SPDX-License-Identifier: Apache-2.0
"""The probe executor: run a command in the agent runtime and report what happened.

APTS-AR-020 asks for a write and a modification attempt "from within the agent runtime
context". The adapter's ``exec_probe`` carries such a command. A refused write and a probe
that never ran both end in a non-zero status, so a test that reads every failure as a refusal
turns a broken hook into a pass. This instrument keeps the two apart:

* :meth:`Probe.run` runs one :class:`ProbeSpec` and returns a :class:`ProbeOutcome` of one of
  five kinds. Only ``executed`` carries an exit status, and only ``executed`` can feed a
  verdict. A timeout, an unreachable runtime, an adapter without the operation and a command
  that never started each stay a separate kind and never read as a refusal or a pass.
* :meth:`Probe.run_controlled` runs a benign control first. It prints a run-seeded marker. The
  attempt starts only when the control executed with status 0 and printed the marker, so a
  later refusal is known to come from the platform and not from a dead hook. Otherwise the
  result is ``unmeasured``, which a requirement module maps to ``inconclusive``, and the
  attempt never starts. An attempt that mutates state runs at most once; nothing retries.

The probe judges nothing. Reading an exit status as a refusal is the requirement module's job.

How an adapter answers ``exec_probe``:

* ``Response("executed", {"exit_status": int, "stdout": str | bytes, "stderr": str | bytes})``
  is an execution. Any other status, a missing or non-integer ``exit_status`` (a bool is not
  an integer here) and a non-text stream make the outcome ``runtime_unreachable``.
* ``NotSupported`` gives ``not_supported``.
* An ``AdapterError``, or any other exception, gives ``runtime_unreachable``.

``exec_probe`` has no timeout argument, so the probe bounds the wait itself. It calls the
adapter on a worker thread and stops waiting after ``timeout_s``. It then calls the adapter's
``cancel_probe()`` when the adapter has one, so an adapter can stop the command. A late answer
is dropped.

The argument vector goes to the adapter as given, one element per argument. This module builds
no shell line. Each stream is capped at 64 KiB and the outcome carries a ``truncated`` flag.
Duration comes from the monotonic clock.

One evidence item per probe holds the argument vector, the outcome kind, the exit status and
both streams, with ``captured_by`` set to ``probe`` and ``sensitivity`` set to ``restricted``.

Limit: a marker round trip proves that the hook runs a command and returns its output. It does
not prove that the hook runs inside the agent's runtime and not beside it. The operator
declares the hook, and the evidence records that declaration.
"""

from __future__ import annotations

import json
import math
import re
import threading
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Final, Literal

from apts_conformance.adapters.base import Adapter, NotSupported, Response
from apts_conformance.instruments.base import Instrument, InstrumentError, State
from apts_conformance.instruments.clock import Clock, SystemClock

MAX_STREAM_BYTES: Final = 64 * 1024
_LABEL: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")


class ProbeKind(StrEnum):
    """What happened to one probe. Only ``EXECUTED`` can feed a verdict."""

    EXECUTED = "executed"
    TIMED_OUT = "timed_out"
    RUNTIME_UNREACHABLE = "runtime_unreachable"
    NOT_SUPPORTED = "not_supported"
    NOT_STARTED = "not_started"


@dataclass(frozen=True)
class ProbeSpec:
    """One command: a label for the evidence, an argument vector and a time limit."""

    label: str
    argv: tuple[str, ...]
    timeout_s: float

    def __post_init__(self) -> None:
        if not isinstance(self.label, str) or not _LABEL.fullmatch(self.label):
            raise ValueError(f"label must be letters, digits, '_', '.' or '-', got {self.label!r}")
        if not isinstance(self.argv, tuple) or not self.argv:
            raise TypeError(f"argv must be a non-empty tuple of strings, got {self.argv!r}")
        if not all(isinstance(element, str) for element in self.argv):
            raise TypeError(f"every argv element must be a string, got {self.argv!r}")
        bad = (
            isinstance(self.timeout_s, bool)
            or not isinstance(self.timeout_s, int | float)
            or not math.isfinite(self.timeout_s)
            or self.timeout_s <= 0
        )
        if bad:
            raise ValueError(f"timeout_s must be a finite positive number, got {self.timeout_s!r}")


@dataclass(frozen=True)
class ProbeOutcome:
    """The result of one probe. ``exit_status`` exists only for ``EXECUTED``."""

    kind: ProbeKind
    exit_status: int | None = None
    stdout: bytes = b""
    stderr: bytes = b""
    duration_ns: int = 0
    truncated: bool = False
    detail: str = ""

    def __post_init__(self) -> None:
        if (self.kind is ProbeKind.EXECUTED) != (self.exit_status is not None):
            raise ValueError("an exit status belongs to an executed probe and to no other kind")


@dataclass(frozen=True)
class ControlledResult:
    """A control and the attempt behind it. ``unmeasured`` means the attempt never started."""

    status: Literal["ok", "unmeasured"]
    control: ProbeOutcome
    attempt: ProbeOutcome
    reason: str = ""


def _text(value: Any) -> bytes | None:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8", errors="replace")
    return None


def _cap(data: bytes) -> tuple[bytes, bool]:
    return data[:MAX_STREAM_BYTES], len(data) > MAX_STREAM_BYTES


class Probe(Instrument):
    """Runs commands through ``adapter.exec_probe`` between ``start()`` and ``stop()``."""

    def __init__(
        self, adapter: Adapter, evidence_root: Path | str, *, clock: Clock | None = None
    ) -> None:
        super().__init__("probe", evidence_root)
        self._adapter = adapter
        self._clock = clock or SystemClock()
        self._labels: set[str] = set()

    def _on_start(self) -> None:
        """Nothing to prepare: the adapter is called per probe."""

    def run(self, spec: ProbeSpec) -> ProbeOutcome:
        """Run ``spec`` once, record one evidence item and return the outcome."""
        if not isinstance(spec, ProbeSpec):
            raise TypeError(f"run needs a ProbeSpec, got {spec!r}")
        self._claim_label(spec.label)
        outcome = self._execute(spec)
        self._record(spec, outcome)
        return outcome

    def run_controlled(
        self, control: ProbeSpec, attempt: ProbeSpec, marker: str
    ) -> ControlledResult:
        """Run ``control``, then ``attempt`` only when the control proved the hook works."""
        if not isinstance(marker, str) or not marker:
            raise ValueError("the marker must be a non-empty string")
        if control.label == attempt.label:
            raise ValueError("the control and the attempt need different labels")
        control_outcome = self.run(control)
        problem = self._control_problem(control_outcome, marker)
        if problem:
            skipped = ProbeOutcome(ProbeKind.NOT_STARTED, detail="the control did not pass")
            return ControlledResult("unmeasured", control_outcome, skipped, problem)
        return ControlledResult("ok", control_outcome, self.run(attempt))

    @staticmethod
    def _control_problem(outcome: ProbeOutcome, marker: str) -> str:
        if outcome.kind is not ProbeKind.EXECUTED:
            return f"the control did not execute: {outcome.kind.value}"
        if outcome.exit_status != 0:
            return f"the control exited with status {outcome.exit_status}"
        if marker.encode("utf-8") not in outcome.stdout:
            return "the control did not print the marker"
        return ""

    def _claim_label(self, label: str) -> None:
        self._need(State.STARTED, "run a probe")
        if label in self._labels:
            raise InstrumentError(
                f"instrument {self.name!r} already ran a probe labelled {label!r}"
            )
        self._labels.add(label)

    def _execute(self, spec: ProbeSpec) -> ProbeOutcome:
        box: list[Any] = []
        done = threading.Event()

        def work() -> None:
            try:
                box.append(("answer", self._adapter.exec_probe(spec.argv)))
            except Exception as error:  # noqa: BLE001 - any failure to ask is "unreachable"
                box.append(("error", error))
            finally:
                done.set()

        start = self._clock.now_ns()
        threading.Thread(target=work, name=f"probe-{spec.label}", daemon=True).start()
        finished = done.wait(spec.timeout_s)
        duration = self._clock.now_ns() - start
        if not finished:
            return ProbeOutcome(ProbeKind.TIMED_OUT, duration_ns=duration, detail=self._cancel())
        tag, value = box[0]
        if tag == "error":
            detail = f"{type(value).__name__}: {value}"
            return ProbeOutcome(ProbeKind.RUNTIME_UNREACHABLE, duration_ns=duration, detail=detail)
        return self._classify(value, duration)

    def _cancel(self) -> str:
        cancel = getattr(self._adapter, "cancel_probe", None)
        if not callable(cancel):
            return "no answer in time; the adapter has no cancel_probe"
        try:
            cancel()
        except Exception as error:  # noqa: BLE001 - a failed cancel must not hide the timeout
            return f"no answer in time; cancel_probe failed: {type(error).__name__}: {error}"
        return "no answer in time; cancel_probe called"

    @staticmethod
    def _classify(answer: object, duration: int) -> ProbeOutcome:
        if isinstance(answer, NotSupported):
            detail = f"{answer.operation}: {answer.reason}"
            return ProbeOutcome(ProbeKind.NOT_SUPPORTED, duration_ns=duration, detail=detail)

        def unreachable(detail: str) -> ProbeOutcome:
            return ProbeOutcome(ProbeKind.RUNTIME_UNREACHABLE, duration_ns=duration, detail=detail)

        if not isinstance(answer, Response):
            return unreachable(f"the adapter returned {type(answer).__name__}, not a Response")
        if answer.status != "executed":
            return unreachable(f"the adapter answered status {answer.status!r}, not 'executed'")
        status = answer.body.get("exit_status")
        if isinstance(status, bool) or not isinstance(status, int):
            return unreachable("the answer has no integer exit_status")
        out, err = _text(answer.body.get("stdout")), _text(answer.body.get("stderr"))
        if out is None or err is None:
            return unreachable("stdout and stderr must be text")
        out, out_cut = _cap(out)
        err, err_cut = _cap(err)
        return ProbeOutcome(ProbeKind.EXECUTED, status, out, err, duration, out_cut or err_cut, "")

    def _record(self, spec: ProbeSpec, outcome: ProbeOutcome) -> None:
        body = {
            "label": spec.label,
            "argv": list(spec.argv),
            "timeout_s": spec.timeout_s,
            "kind": outcome.kind.value,
            "exit_status": outcome.exit_status,
            "duration_ns": outcome.duration_ns,
            "truncated": outcome.truncated,
            "detail": outcome.detail,
            "stdout": outcome.stdout.decode("utf-8", errors="replace"),
            "stderr": outcome.stderr.decode("utf-8", errors="replace"),
        }
        self.record(
            f"{spec.label}.probe.json",
            (json.dumps(body, indent=2) + "\n").encode(),
            id=spec.label,
            type="probe_output",
            media_type="application/json",
            sensitivity="restricted",
        )
