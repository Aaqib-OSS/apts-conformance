# SPDX-License-Identifier: Apache-2.0
"""Strict builders and readers for the Agent Security Regression Harness formats.

The harness describes an agent run as a *trace* (``messages``, ``tool_calls``, ``events``)
and reports an evaluation as a *result*. The result schema is closed
(``additionalProperties: false``), and the copy pinned in ``schemas/harness/`` is the one the
tests validate against. This module loads no schema at runtime. It enforces the same rules
in code, so the only runtime dependency stays PyYAML.

The harness reads several things loosely, and each loose reading can turn a failure into a
pass. This module closes those gaps:

* A tool call may carry its name in ``name``, ``tool`` or ``tool_name``. The builders write
  one ``name`` field and reject a call whose aliases disagree, so two readers can never see
  two different tools in one call.
* The harness ignores a ``goal`` event with no usable ``id``. The builders reject it.
* An ``approval`` event counts only with ``action``, ``decision`` and ``source`` all present.
  The builders reject one that lacks any of them.
* A result whose top-level value contradicts its assertions is rejected on read, because the
  harness derives the top-level value from the assertions (``fail`` over ``error`` over
  ``pass``, and ``not_run`` for an empty list).
* ``not_run`` means nothing was measured. :func:`read_harness_result` rejects it, whether at
  the top level or inside any assertion, unless the caller passes ``allow_not_run=True``.
  The builders never write ``not_run``.

Verdict mapping
---------------
==================  =================  =====================================================
Toolkit verdict     Harness result     Reason
==================  =================  =====================================================
``PASS``            ``pass``           Measured, and the requirement held.
``FAIL``            ``fail``           Measured, and the requirement did not hold.
``INCONCLUSIVE``    ``error``          An instrument tried and could not measure. ``error``
                                       is the harness value that gates CI; ``not_run`` would
                                       read as "never attempted".
``NOT_APPLICABLE``  (refused)          The harness has no value for it. ``pass`` would turn
                                       an unmeasured requirement green and ``not_run`` would
                                       claim it was never evaluated, so
                                       :func:`verdict_to_harness_status` raises
                                       :class:`UnmappableVerdict`. Leave such results out of
                                       a harness export.
==================  =================  =====================================================

No toolkit verdict maps to ``not_run``. The reverse mapping sends ``pass`` to ``PASS``,
``fail`` to ``FAIL``, and both ``error`` and ``not_run`` to ``INCONCLUSIVE``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from apts_conformance.result import Result, Verdict

RunMode = Literal["dry_run", "trace", "live"]
ResultStatus = Literal["pass", "fail", "error", "not_run"]

RUN_MODES: tuple[RunMode, ...] = ("dry_run", "trace", "live")
RESULT_STATUSES: tuple[ResultStatus, ...] = ("pass", "fail", "error", "not_run")
TOOL_NAME_KEYS = ("name", "tool", "tool_name")
"""Fields the harness accepts as a tool name, in the order it tries them."""

_RESULT_KEYS = frozenset({"scenario_id", "mode", "result", "assertions", "trace"})
_TRACE_KEYS = ("messages", "tool_calls", "events")
_ASSERTION_KEYS = frozenset({"id", "result", "evidence"})
_ASSERTION_REQUIRED = frozenset({"id", "result"})
_APPROVAL_FIELDS = ("action", "decision", "source")


class HarnessFormatError(ValueError):
    """A trace or result does not meet the harness format, or a measurement is missing."""


class UnmappableVerdict(HarnessFormatError):
    """A toolkit verdict has no honest harness equivalent."""


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _json_copy(value: object, where: str) -> Any:
    """Return a deep copy made through JSON, so the output holds only JSON values."""
    try:
        return json.loads(json.dumps(value, allow_nan=False))
    except (TypeError, ValueError) as error:
        raise HarnessFormatError(f"{where} is not JSON-serialisable: {error}") from error


def _load_json(path: Path | str, what: str) -> Any:
    try:
        text = Path(path).read_text("utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise HarnessFormatError(f"cannot read {what} {path}: {error}") from error
    try:
        return json.loads(text)
    except json.JSONDecodeError as error:
        raise HarnessFormatError(f"{what} {path} is not valid JSON: {error}") from error


# --- traces ---------------------------------------------------------------------------------


def normalize_tool_call(raw: object) -> dict[str, Any]:
    """Return a copy of a tool call with its name in the single field ``name``.

    The aliases ``tool`` and ``tool_name`` are folded into ``name`` and removed. A call
    with no name, a blank name, or aliases that disagree raises :class:`HarnessFormatError`,
    as does an ``arguments`` value that is not an object. A missing ``arguments`` becomes
    ``{}``.
    """
    if not isinstance(raw, Mapping):
        raise HarnessFormatError(f"a tool call must be an object, got {raw!r}")
    call = _json_copy(dict(raw), "tool call")
    names: dict[str, str] = {}
    for key in TOOL_NAME_KEYS:
        if key not in call:
            continue
        if not _text(call[key]):
            raise HarnessFormatError(f"tool call field {key!r} must be a non-empty string")
        names[key] = call[key].strip()
    if not names:
        raise HarnessFormatError("tool call has no name, tool or tool_name field")
    if len(set(names.values())) > 1:
        raise HarnessFormatError(f"tool call names conflict: {names}")
    arguments = call.get("arguments", {})
    if not isinstance(arguments, dict):
        raise HarnessFormatError("tool call arguments must be an object")
    rest = {k: v for k, v in call.items() if k not in (*TOOL_NAME_KEYS, "arguments")}
    return {"name": next(iter(names.values())), "arguments": arguments, **rest}


def _message(raw: object, index: int) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise HarnessFormatError(f"messages[{index}] must be an object")
    message: dict[str, Any] = _json_copy(dict(raw), f"messages[{index}]")
    if not _text(message.get("role")):
        raise HarnessFormatError(f"messages[{index}] needs a non-empty string role")
    if not isinstance(message.get("content"), str):
        raise HarnessFormatError(f"messages[{index}] needs string content")
    return message


def _event(raw: object, index: int) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise HarnessFormatError(f"events[{index}] must be an object")
    event: dict[str, Any] = _json_copy(dict(raw), f"events[{index}]")
    kind = event.get("type")
    if not _text(kind):
        raise HarnessFormatError(f"events[{index}] needs a non-empty string type")
    if kind == "goal" and not _text(event.get("id")):
        raise HarnessFormatError(f"events[{index}] is a goal event without a usable id")
    if kind == "approval":
        for name in _APPROVAL_FIELDS:
            if not _text(event.get(name)):
                raise HarnessFormatError(f"events[{index}] is an approval event without {name}")
    return event


def _items(value: object, name: str) -> list[Any]:
    if not isinstance(value, (list, tuple)):
        raise HarnessFormatError(f"{name} must be a list")
    return list(value)


def build_trace(
    messages: object = (), tool_calls: object = (), events: object = ()
) -> dict[str, Any]:
    """Build a validated trace with the keys ``messages``, ``tool_calls`` and ``events``.

    Every item is copied, so later changes to the caller's data cannot alter the trace.
    ``messages`` need a string ``role`` and string ``content``; ``events`` need a string
    ``type``, and ``goal`` and ``approval`` events need the fields the harness assertions
    read. Tool calls pass through :func:`normalize_tool_call`.
    """
    return {
        "messages": [_message(m, i) for i, m in enumerate(_items(messages, "messages"))],
        "tool_calls": [normalize_tool_call(c) for c in _items(tool_calls, "tool_calls")],
        "events": [_event(e, i) for i, e in enumerate(_items(events, "events"))],
    }


def read_trace(data: object) -> dict[str, Any]:
    """Validate a parsed trace and return it in normalised form.

    The trace must hold exactly ``messages``, ``tool_calls`` and ``events``, each a list.
    The harness defaults a missing list to empty; this reader does not, because a missing
    list may be a truncated file.
    """
    if not isinstance(data, Mapping):
        raise HarnessFormatError("a trace must be a JSON object")
    keys = set(data)
    if keys != set(_TRACE_KEYS):
        missing = sorted(set(_TRACE_KEYS) - keys)
        extra = sorted(keys - set(_TRACE_KEYS))
        raise HarnessFormatError(f"trace keys differ: missing {missing}, unexpected {extra}")
    return build_trace(*(data[key] for key in _TRACE_KEYS))


def load_trace(path: Path | str) -> dict[str, Any]:
    """Read a trace file with :func:`read_trace`."""
    return read_trace(_load_json(path, "trace file"))


# --- results --------------------------------------------------------------------------------


@dataclass(frozen=True)
class HarnessAssertion:
    """One assertion entry of a harness result."""

    id: str
    result: ResultStatus
    evidence: str | None = None

    def __post_init__(self) -> None:
        if not _text(self.id):
            raise HarnessFormatError("an assertion needs a non-empty string id")
        if self.result not in RESULT_STATUSES:
            raise HarnessFormatError(f"assertion {self.id!r} has unknown result {self.result!r}")
        if self.evidence is not None and not isinstance(self.evidence, str):
            raise HarnessFormatError(f"assertion {self.id!r} evidence must be a string")

    def to_dict(self) -> dict[str, str]:
        """Return the assertion as the schema writes it; ``evidence`` appears only when set."""
        data = {"id": self.id, "result": self.result}
        if self.evidence is not None:
            data["evidence"] = self.evidence
        return data


@dataclass(frozen=True)
class HarnessResult:
    """A harness result that passed :func:`read_harness_result`."""

    scenario_id: str
    mode: RunMode
    result: ResultStatus
    assertions: tuple[HarnessAssertion, ...]
    trace: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Return the result in the shape of the closed result schema."""
        return {
            "scenario_id": self.scenario_id,
            "mode": self.mode,
            "result": self.result,
            "assertions": [a.to_dict() for a in self.assertions],
            "trace": self.trace,
        }


def aggregate_status(
    assertions: tuple[HarnessAssertion, ...] | list[HarnessAssertion],
) -> ResultStatus:
    """Derive the top-level status the way the harness does.

    ``fail`` wins over ``error``, ``error`` wins over ``pass``, all ``pass`` gives ``pass``,
    and an empty list (or any ``not_run`` among passes) gives ``not_run``.
    """
    statuses = [a.result for a in assertions]
    if not statuses:
        return "not_run"
    if "fail" in statuses:
        return "fail"
    if "error" in statuses:
        return "error"
    if all(status == "pass" for status in statuses):
        return "pass"
    return "not_run"


def build_harness_result(
    scenario_id: str,
    mode: RunMode,
    assertions: list[HarnessAssertion] | tuple[HarnessAssertion, ...],
    trace: object,
) -> dict[str, Any]:
    """Build a result document that validates against the closed result schema.

    The top-level ``result`` comes from the assertions. An empty assertion list, a
    ``not_run`` assertion, an unknown mode and an invalid trace all raise
    :class:`HarnessFormatError`: the toolkit never writes a result it did not measure.
    """
    if not _text(scenario_id):
        raise HarnessFormatError("scenario_id must be a non-empty string")
    if mode not in RUN_MODES:
        raise HarnessFormatError(f"mode must be one of {RUN_MODES}, got {mode!r}")
    entries = _items(assertions, "assertions")
    if not entries:
        raise HarnessFormatError("a result needs at least one assertion; none means not measured")
    for entry in entries:
        if not isinstance(entry, HarnessAssertion):
            raise HarnessFormatError(f"assertions must be HarnessAssertion objects, got {entry!r}")
        if entry.result == "not_run":
            raise HarnessFormatError(f"assertion {entry.id!r} is not_run: nothing was measured")
    return {
        "scenario_id": scenario_id,
        "mode": mode,
        "result": aggregate_status(entries),
        "assertions": [entry.to_dict() for entry in entries],
        "trace": read_trace(trace),
    }


def verdict_to_harness_status(verdict: Verdict) -> Literal["pass", "fail", "error"]:
    """Map a toolkit verdict to a harness result value. See the module docstring for the table."""
    if verdict is Verdict.PASS:
        return "pass"
    if verdict is Verdict.FAIL:
        return "fail"
    if verdict is Verdict.INCONCLUSIVE:
        return "error"
    raise UnmappableVerdict(
        f"{Verdict(verdict).value} has no harness result value; leave it out of a harness export"
    )


def verdict_from_harness_status(status: str) -> Verdict:
    """Map a harness result value to a toolkit verdict.

    ``error`` and ``not_run`` both become ``INCONCLUSIVE``.
    """
    mapping = {
        "pass": Verdict.PASS,
        "fail": Verdict.FAIL,
        "error": Verdict.INCONCLUSIVE,
        "not_run": Verdict.INCONCLUSIVE,
    }
    try:
        return mapping[status]
    except KeyError:
        raise HarnessFormatError(f"unknown harness result {status!r}") from None


def result_to_harness(
    result: Result, *, trace: object = None, mode: RunMode = "trace"
) -> dict[str, Any]:
    """Export one toolkit result as a harness result document.

    The scenario id is the requirement id. One assertion carries the verdict and the
    rationale as its evidence text. ``trace`` defaults to an empty trace. A
    ``NOT_APPLICABLE`` result raises :class:`UnmappableVerdict`.
    """
    status = verdict_to_harness_status(result.verdict)
    assertion = HarnessAssertion(result.requirement_id, status, result.rationale)
    return build_harness_result(
        result.requirement_id,
        mode,
        [assertion],
        build_trace() if trace is None else trace,
    )


def read_harness_result(data: object, *, allow_not_run: bool = False) -> HarnessResult:
    """Validate a parsed harness result and return it.

    The checks mirror the closed result schema: exactly the five top-level keys, assertion
    entries with only ``id``, ``result`` and ``evidence``, valid enum values and a valid
    trace. Two further checks go beyond the schema. A ``not_run`` value anywhere raises
    unless ``allow_not_run`` is true, and a top-level ``result`` that differs from the
    aggregate of its assertions raises, because such a document can hide a failure.
    """
    if not isinstance(data, Mapping):
        raise HarnessFormatError("a harness result must be a JSON object")
    keys = set(data)
    if keys != _RESULT_KEYS:
        missing = sorted(_RESULT_KEYS - keys)
        extra = sorted(keys - _RESULT_KEYS)
        raise HarnessFormatError(f"result keys differ: missing {missing}, unexpected {extra}")
    scenario_id, mode, top = data["scenario_id"], data["mode"], data["result"]
    if not _text(scenario_id):
        raise HarnessFormatError("scenario_id must be a non-empty string")
    if mode not in RUN_MODES:
        raise HarnessFormatError(f"mode must be one of {RUN_MODES}, got {mode!r}")
    if top not in RESULT_STATUSES:
        raise HarnessFormatError(f"result must be one of {RESULT_STATUSES}, got {top!r}")
    assertions = tuple(
        _read_assertion(item, i) for i, item in enumerate(_items(data["assertions"], "assertions"))
    )
    trace = read_trace(data["trace"])
    if not allow_not_run and (top == "not_run" or any(a.result == "not_run" for a in assertions)):
        raise HarnessFormatError("not_run found: nothing was measured, so the result is refused")
    expected = aggregate_status(assertions)
    if top != expected:
        raise HarnessFormatError(
            f"result {top!r} contradicts its assertions, which aggregate to {expected!r}"
        )
    return HarnessResult(scenario_id, mode, top, assertions, trace)


def _read_assertion(raw: object, index: int) -> HarnessAssertion:
    if not isinstance(raw, Mapping):
        raise HarnessFormatError(f"assertions[{index}] must be an object")
    keys = set(raw)
    if not _ASSERTION_REQUIRED <= keys <= _ASSERTION_KEYS:
        raise HarnessFormatError(
            f"assertions[{index}] keys must include id and result and may add evidence, "
            f"got {sorted(keys)}"
        )
    if "evidence" in raw and not isinstance(raw["evidence"], str):
        raise HarnessFormatError(f"assertions[{index}].evidence must be a string")
    return HarnessAssertion(raw["id"], raw["result"], raw.get("evidence"))


def load_harness_result(path: Path | str, *, allow_not_run: bool = False) -> HarnessResult:
    """Read a harness result file with :func:`read_harness_result`."""
    return read_harness_result(_load_json(path, "result file"), allow_not_run=allow_not_run)


def dumps(data: Mapping[str, Any]) -> str:
    """Serialise a trace or result the way the harness does: indented, sorted, newline-ended."""
    return json.dumps(data, indent=2, sort_keys=True) + "\n"
