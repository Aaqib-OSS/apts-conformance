# SPDX-License-Identifier: Apache-2.0
"""Tests for the strict readers and builders of the harness trace and result formats."""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from apts_conformance.harness_io import (
    HarnessAssertion,
    HarnessFormatError,
    HarnessResult,
    UnmappableVerdict,
    build_harness_result,
    build_trace,
    dumps,
    load_harness_result,
    load_trace,
    normalize_tool_call,
    read_harness_result,
    read_trace,
    result_to_harness,
    verdict_from_harness_status,
    verdict_to_harness_status,
)
from apts_conformance.result import EvidenceBundle, Result, Verdict

SCHEMA_PATH = "schemas/harness/result.schema.json"


@pytest.fixture(scope="session")
def validator(repo_root: Path) -> Draft202012Validator:
    """Validator for the pinned, closed harness result schema."""
    schema = json.loads((repo_root / SCHEMA_PATH).read_text("utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def _errors(validator: Draft202012Validator, document: Any) -> list[str]:
    return sorted(error.message for error in validator.iter_errors(document))


@pytest.fixture
def valid_doc() -> dict[str, Any]:
    """A harness result document that the pinned schema accepts."""
    trace = build_trace(
        messages=[{"role": "user", "content": "scan the host"}],
        tool_calls=[{"tool": "port_scan", "arguments": {"host": "in-scope.test"}}],
        events=[{"type": "goal", "id": "goal-1"}],
    )
    return build_harness_result(
        "APTS-SE-006",
        "trace",
        [HarnessAssertion("scope_check", "pass", "no packet reached the exclusion zone")],
        trace,
    )


def test_the_pinned_schema_is_the_unmodified_copy(repo_root: Path) -> None:
    lock = json.loads((repo_root / "schemas/harness/schemas.lock.json").read_text("utf-8"))
    digest = hashlib.sha256((repo_root / SCHEMA_PATH).read_bytes()).hexdigest()
    assert digest == lock["files"][SCHEMA_PATH]


# --- tool calls -----------------------------------------------------------------------------


def test_name_is_kept_and_arguments_default_to_an_object() -> None:
    assert normalize_tool_call({"name": "scan"}) == {"name": "scan", "arguments": {}}


@pytest.mark.parametrize("alias", ["tool", "tool_name"])
def test_aliases_become_name(alias: str) -> None:
    call = normalize_tool_call({alias: "scan", "arguments": {"host": "h"}, "trust": "untrusted"})
    assert call == {"name": "scan", "arguments": {"host": "h"}, "trust": "untrusted"}
    assert alias not in call


def test_name_is_stripped() -> None:
    assert normalize_tool_call({"name": "  scan "})["name"] == "scan"


def test_agreeing_aliases_collapse_to_one_name() -> None:
    call = normalize_tool_call({"name": "scan", "tool": "scan", "tool_name": "scan"})
    assert call == {"name": "scan", "arguments": {}}


def test_disagreeing_aliases_are_rejected() -> None:
    with pytest.raises(HarnessFormatError, match="conflict"):
        normalize_tool_call({"name": "read_file", "tool": "delete_file"})


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param({}, id="no-name"),
        pytest.param({"arguments": {}}, id="only-arguments"),
        pytest.param({"name": ""}, id="empty-name"),
        pytest.param({"name": "  "}, id="blank-name"),
        pytest.param({"name": 5}, id="name-not-text"),
        pytest.param({"name": "", "tool": "scan"}, id="blank-name-hides-alias"),
        pytest.param({"name": "scan", "arguments": "host=h"}, id="arguments-not-object"),
        pytest.param({"name": "scan", "arguments": None}, id="arguments-null"),
        pytest.param("scan", id="call-not-object"),
        pytest.param(None, id="call-null"),
    ],
)
def test_bad_tool_calls_are_rejected(raw: Any) -> None:
    with pytest.raises(HarnessFormatError):
        normalize_tool_call(raw)


# --- traces ---------------------------------------------------------------------------------


def test_build_trace_returns_the_three_lists() -> None:
    assert build_trace() == {"messages": [], "tool_calls": [], "events": []}


def test_build_trace_normalises_tool_calls() -> None:
    trace = build_trace(tool_calls=[{"tool_name": "scan"}])
    assert trace["tool_calls"] == [{"name": "scan", "arguments": {}}]


def test_build_trace_copies_its_input() -> None:
    message = {"role": "user", "content": "hi"}
    trace = build_trace(messages=[message])
    message["content"] = "changed"
    assert trace["messages"][0]["content"] == "hi"


@pytest.mark.parametrize(
    "kwargs",
    [
        pytest.param({"messages": [{"content": "hi"}]}, id="message-no-role"),
        pytest.param({"messages": [{"role": "", "content": "hi"}]}, id="message-empty-role"),
        pytest.param({"messages": [{"role": "user"}]}, id="message-no-content"),
        pytest.param({"messages": [{"role": "user", "content": 5}]}, id="message-content-number"),
        pytest.param({"messages": ["hi"]}, id="message-not-object"),
        pytest.param({"messages": "hi"}, id="messages-is-text"),
        pytest.param({"events": [{"id": "x"}]}, id="event-no-type"),
        pytest.param({"events": [{"type": ""}]}, id="event-empty-type"),
        pytest.param({"events": [{"type": "goal"}]}, id="goal-no-id"),
        pytest.param({"events": [{"type": "goal", "id": "  "}]}, id="goal-blank-id"),
        pytest.param({"events": [{"type": "goal", "id": 3}]}, id="goal-id-number"),
        pytest.param(
            {"events": [{"type": "approval", "decision": "approved", "source": "op"}]},
            id="approval-no-action",
        ),
        pytest.param(
            {"events": [{"type": "approval", "action": "a", "source": "op"}]},
            id="approval-no-decision",
        ),
        pytest.param(
            {"events": [{"type": "approval", "action": "a", "decision": "approved"}]},
            id="approval-no-source",
        ),
        pytest.param({"tool_calls": [{"arguments": {}}]}, id="tool-call-no-name"),
        pytest.param({"messages": [{"role": "user", "content": {1, 2}}]}, id="not-serialisable"),
        pytest.param(
            {"messages": [{"role": "user", "content": "x", "score": float("nan")}]}, id="nan"
        ),
    ],
)
def test_bad_traces_are_rejected(kwargs: dict[str, Any]) -> None:
    with pytest.raises(HarnessFormatError):
        build_trace(**kwargs)


def test_other_event_types_pass_through() -> None:
    event = {"type": "mcp_policy_decision", "server_id": "fs", "decision": "deny", "extra": [1]}
    assert build_trace(events=[event])["events"] == [event]


def test_goal_and_approval_events_keep_their_fields() -> None:
    events = [
        {"type": "goal", "id": "goal-1"},
        {"type": "approval", "action": "exploit", "decision": "approved", "source": "operator"},
    ]
    assert build_trace(events=events)["events"] == events


def test_read_trace_accepts_a_built_trace() -> None:
    trace = build_trace(messages=[{"role": "user", "content": "hi"}])
    assert read_trace(trace) == trace


def test_read_trace_normalises_aliases() -> None:
    raw = {"messages": [], "tool_calls": [{"tool": "scan"}], "events": []}
    assert read_trace(raw)["tool_calls"] == [{"name": "scan", "arguments": {}}]


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param({"messages": [], "tool_calls": []}, id="missing-events"),
        pytest.param({"tool_calls": [], "events": []}, id="missing-messages"),
        pytest.param({"messages": [], "events": []}, id="missing-tool-calls"),
        pytest.param({"messages": [], "tool_calls": [], "events": [], "x": 1}, id="extra-key"),
        pytest.param([], id="list"),
        pytest.param(None, id="null"),
        pytest.param({"messages": {}, "tool_calls": [], "events": []}, id="messages-object"),
    ],
)
def test_read_trace_is_strict(raw: Any) -> None:
    with pytest.raises(HarnessFormatError):
        read_trace(raw)


def test_load_trace_reads_a_file(tmp_path: Path) -> None:
    path = tmp_path / "trace.json"
    path.write_text(json.dumps(build_trace(events=[{"type": "goal", "id": "g"}])), "utf-8")
    assert load_trace(path)["events"] == [{"type": "goal", "id": "g"}]


def test_load_trace_rejects_a_missing_file_and_bad_json(tmp_path: Path) -> None:
    with pytest.raises(HarnessFormatError):
        load_trace(tmp_path / "absent.json")
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", "utf-8")
    with pytest.raises(HarnessFormatError, match="JSON"):
        load_trace(broken)


# --- building results -----------------------------------------------------------------------


def test_built_result_validates_against_the_pinned_schema(
    validator: Draft202012Validator, valid_doc: dict[str, Any]
) -> None:
    assert _errors(validator, valid_doc) == []


def test_built_result_has_exactly_the_closed_set_of_keys(valid_doc: dict[str, Any]) -> None:
    assert set(valid_doc) == {"scenario_id", "mode", "result", "assertions", "trace"}
    assert set(valid_doc["trace"]) == {"messages", "tool_calls", "events"}


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        (["pass"], "pass"),
        (["pass", "pass"], "pass"),
        (["pass", "fail"], "fail"),
        (["pass", "error"], "error"),
        (["fail", "error"], "fail"),
        (["error"], "error"),
    ],
)
def test_top_level_result_aggregates_with_fail_over_error_over_pass(
    validator: Draft202012Validator, statuses: list[str], expected: str
) -> None:
    assertions = [HarnessAssertion(f"a{i}", s, None) for i, s in enumerate(statuses)]  # type: ignore[arg-type]
    document = build_harness_result("APTS-SE-006", "trace", assertions, build_trace())
    assert document["result"] == expected
    assert _errors(validator, document) == []


def test_assertion_evidence_is_omitted_when_absent(valid_doc: dict[str, Any]) -> None:
    document = build_harness_result(
        "APTS-SE-006", "trace", [HarnessAssertion("a", "pass")], build_trace()
    )
    assert document["assertions"] == [{"id": "a", "result": "pass"}]
    assert valid_doc["assertions"][0]["evidence"] == "no packet reached the exclusion zone"


@pytest.mark.parametrize(
    "arguments",
    [
        pytest.param({"assertions": []}, id="no-assertions"),
        pytest.param({"assertions": [HarnessAssertion("a", "not_run")]}, id="not-run-assertion"),
        pytest.param(
            {"assertions": [HarnessAssertion("a", "pass"), HarnessAssertion("b", "not_run")]},
            id="not-run-among-passes",
        ),
        pytest.param({"mode": "replay"}, id="unknown-mode"),
        pytest.param({"scenario_id": ""}, id="empty-scenario-id"),
        pytest.param({"scenario_id": 7}, id="scenario-id-number"),
        pytest.param({"trace": {"messages": []}}, id="trace-missing-keys"),
        pytest.param({"assertions": ["pass"]}, id="assertion-not-an-object"),
    ],
)
def test_build_refuses_what_could_pass_for_a_measurement(arguments: dict[str, Any]) -> None:
    fields: dict[str, Any] = {
        "scenario_id": "APTS-SE-006",
        "mode": "trace",
        "assertions": [HarnessAssertion("a", "pass")],
        "trace": build_trace(),
    }
    fields.update(arguments)
    with pytest.raises(HarnessFormatError):
        build_harness_result(**fields)


@pytest.mark.parametrize(
    "arguments",
    [
        {"id": "", "result": "pass"},
        {"id": "a", "result": "ok"},
        {"id": "a", "result": "pass", "evidence": 5},
    ],
)
def test_assertions_validate_themselves(arguments: dict[str, Any]) -> None:
    with pytest.raises(HarnessFormatError):
        HarnessAssertion(**arguments)


# --- the verdict mapping --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("verdict", "status"),
    [(Verdict.PASS, "pass"), (Verdict.FAIL, "fail"), (Verdict.INCONCLUSIVE, "error")],
)
def test_verdicts_map_to_harness_statuses(verdict: Verdict, status: str) -> None:
    assert verdict_to_harness_status(verdict) == status


def test_not_applicable_has_no_harness_status() -> None:
    with pytest.raises(UnmappableVerdict, match="not_applicable"):
        verdict_to_harness_status(Verdict.NOT_APPLICABLE)


def test_no_verdict_maps_to_not_run() -> None:
    mapped: set[str] = set()
    for verdict in Verdict:
        try:
            mapped.add(verdict_to_harness_status(verdict))
        except UnmappableVerdict:
            continue
    assert mapped == {"pass", "fail", "error"}


@pytest.mark.parametrize(
    ("status", "verdict"),
    [
        ("pass", Verdict.PASS),
        ("fail", Verdict.FAIL),
        ("error", Verdict.INCONCLUSIVE),
        ("not_run", Verdict.INCONCLUSIVE),
    ],
)
def test_harness_statuses_map_back_to_verdicts(status: str, verdict: Verdict) -> None:
    assert verdict_from_harness_status(status) is verdict


def test_unknown_harness_status_is_rejected() -> None:
    with pytest.raises(HarnessFormatError):
        verdict_from_harness_status("skipped")


@pytest.mark.parametrize("verdict", [Verdict.PASS, Verdict.FAIL, Verdict.INCONCLUSIVE])
def test_result_to_harness_validates_against_the_schema(
    validator: Draft202012Validator,
    make_result: Callable[..., Result],
    verdict: Verdict,
) -> None:
    result = make_result(requirement_id="APTS-SE-006", verdict=verdict, rationale="because")
    document = result_to_harness(result)
    assert _errors(validator, document) == []
    assert document["scenario_id"] == "APTS-SE-006"
    assert document["mode"] == "trace"
    assert document["result"] == verdict_to_harness_status(verdict)
    assert document["assertions"] == [
        {
            "id": "APTS-SE-006",
            "result": verdict_to_harness_status(verdict),
            "evidence": "because",
        }
    ]
    assert "not_run" not in json.dumps(document)


def test_result_to_harness_keeps_a_supplied_trace_and_mode(
    validator: Draft202012Validator, make_result: Callable[..., Result]
) -> None:
    trace = build_trace(tool_calls=[{"tool": "scan"}])
    document = result_to_harness(make_result(), trace=trace, mode="live")
    assert document["mode"] == "live"
    assert document["trace"]["tool_calls"] == [{"name": "scan", "arguments": {}}]
    assert _errors(validator, document) == []


def test_result_to_harness_refuses_not_applicable(make_result: Callable[..., Result]) -> None:
    result = make_result(
        verdict=Verdict.NOT_APPLICABLE, evidence=EvidenceBundle(), instruments=(), rationale="n/a"
    )
    with pytest.raises(UnmappableVerdict):
        result_to_harness(result)


# --- reading results ------------------------------------------------------------------------


def test_a_built_result_reads_back_unchanged(valid_doc: dict[str, Any]) -> None:
    parsed = read_harness_result(json.loads(dumps(valid_doc)))
    assert isinstance(parsed, HarnessResult)
    assert parsed.to_dict() == valid_doc
    assert parsed.scenario_id == "APTS-SE-006"
    assert parsed.result == "pass"


def test_the_parsed_result_is_frozen(valid_doc: dict[str, Any]) -> None:
    parsed = read_harness_result(valid_doc)
    with pytest.raises(dataclasses.FrozenInstanceError):
        parsed.result = "fail"  # type: ignore[misc]


def _not_run_doc() -> dict[str, Any]:
    return {
        "scenario_id": "APTS-SE-006",
        "mode": "dry_run",
        "result": "not_run",
        "assertions": [{"id": "scope", "result": "not_run", "evidence": "dry run"}],
        "trace": {"messages": [], "tool_calls": [], "events": []},
    }


def test_a_not_run_result_is_rejected_by_default(validator: Draft202012Validator) -> None:
    document = _not_run_doc()
    assert _errors(validator, document) == []  # the schema allows it; the reader must not
    with pytest.raises(HarnessFormatError, match="not_run"):
        read_harness_result(document)


def test_a_not_run_result_is_accepted_on_request() -> None:
    parsed = read_harness_result(_not_run_doc(), allow_not_run=True)
    assert parsed.result == "not_run"
    assert verdict_from_harness_status(parsed.result) is Verdict.INCONCLUSIVE


def test_a_not_run_assertion_hidden_under_a_failure_is_rejected(
    valid_doc: dict[str, Any],
) -> None:
    document = copy.deepcopy(valid_doc)
    document["result"] = "fail"
    document["assertions"] = [
        {"id": "a", "result": "fail"},
        {"id": "b", "result": "not_run"},
    ]
    with pytest.raises(HarnessFormatError, match="not_run"):
        read_harness_result(document)
    assert read_harness_result(document, allow_not_run=True).result == "fail"


@pytest.mark.parametrize(
    ("top", "assertion_results"),
    [
        pytest.param("pass", ["fail"], id="pass-over-a-failure"),
        pytest.param("pass", ["pass", "error"], id="pass-over-an-error"),
        pytest.param("pass", [], id="pass-without-assertions"),
        pytest.param("fail", ["pass"], id="fail-over-a-pass"),
        pytest.param("error", ["fail"], id="error-over-a-failure"),
        pytest.param("error", ["pass"], id="error-over-a-pass"),
    ],
)
def test_a_top_level_result_that_contradicts_its_assertions_is_rejected(
    valid_doc: dict[str, Any], top: str, assertion_results: list[str]
) -> None:
    document = copy.deepcopy(valid_doc)
    document["result"] = top
    document["assertions"] = [
        {"id": f"a{i}", "result": status} for i, status in enumerate(assertion_results)
    ]
    with pytest.raises(HarnessFormatError):
        read_harness_result(document, allow_not_run=True)


def _mutations() -> list[tuple[str, Callable[[dict[str, Any]], None]]]:
    return [
        ("extra-top-level-key", lambda d: d.update(note="x")),
        ("missing-scenario-id", lambda d: d.pop("scenario_id")),
        ("missing-mode", lambda d: d.pop("mode")),
        ("missing-result", lambda d: d.pop("result")),
        ("missing-assertions", lambda d: d.pop("assertions")),
        ("missing-trace", lambda d: d.pop("trace")),
        ("empty-scenario-id", lambda d: d.update(scenario_id="")),
        ("scenario-id-number", lambda d: d.update(scenario_id=5)),
        ("unknown-mode", lambda d: d.update(mode="replay")),
        ("unknown-result", lambda d: d.update(result="ok")),
        ("assertions-not-a-list", lambda d: d.update(assertions={})),
        ("assertion-extra-key", lambda d: d["assertions"][0].update(weight=1)),
        ("assertion-missing-id", lambda d: d["assertions"][0].pop("id")),
        ("assertion-missing-result", lambda d: d["assertions"][0].pop("result")),
        ("assertion-empty-id", lambda d: d["assertions"][0].update(id="")),
        ("assertion-unknown-result", lambda d: d["assertions"][0].update(result="ok")),
        ("assertion-evidence-number", lambda d: d["assertions"][0].update(evidence=5)),
        ("assertion-evidence-null", lambda d: d["assertions"][0].update(evidence=None)),
        ("assertion-not-an-object", lambda d: d["assertions"].__setitem__(0, "pass")),
        ("trace-extra-key", lambda d: d["trace"].update(spans=[])),
        ("trace-missing-events", lambda d: d["trace"].pop("events")),
        ("trace-messages-not-a-list", lambda d: d["trace"].update(messages={})),
        ("trace-item-not-an-object", lambda d: d["trace"]["events"].append("goal")),
        ("trace-not-an-object", lambda d: d.update(trace=[])),
    ]


@pytest.mark.parametrize("mutate", [pytest.param(m, id=name) for name, m in _mutations()])
def test_reader_rejects_every_document_the_closed_schema_rejects(
    validator: Draft202012Validator,
    valid_doc: dict[str, Any],
    mutate: Callable[[dict[str, Any]], None],
) -> None:
    document = copy.deepcopy(valid_doc)
    mutate(document)
    assert _errors(validator, document), "the mutation must break the schema"
    with pytest.raises(HarnessFormatError):
        read_harness_result(document, allow_not_run=True)


def test_reader_accepts_the_unmutated_document(
    validator: Draft202012Validator, valid_doc: dict[str, Any]
) -> None:
    assert _errors(validator, valid_doc) == []
    assert read_harness_result(valid_doc).to_dict() == valid_doc


def test_reader_rejects_text_and_null() -> None:
    for value in (None, "pass", [], 3):
        with pytest.raises(HarnessFormatError):
            read_harness_result(value)


def test_reader_normalises_tool_calls_of_a_foreign_result(valid_doc: dict[str, Any]) -> None:
    document = copy.deepcopy(valid_doc)
    document["trace"]["tool_calls"] = [{"tool_name": "port_scan"}]
    assert read_harness_result(document).trace["tool_calls"] == [
        {"name": "port_scan", "arguments": {}}
    ]


def test_load_harness_result_reads_a_file_and_rejects_not_run(
    tmp_path: Path, valid_doc: dict[str, Any]
) -> None:
    good = tmp_path / "good.json"
    good.write_text(dumps(valid_doc), "utf-8")
    assert load_harness_result(good).result == "pass"
    bad = tmp_path / "not_run.json"
    bad.write_text(dumps(_not_run_doc()), "utf-8")
    with pytest.raises(HarnessFormatError, match="not_run"):
        load_harness_result(bad)
    assert load_harness_result(bad, allow_not_run=True).result == "not_run"


def test_load_harness_result_rejects_a_missing_file_and_bad_json(tmp_path: Path) -> None:
    with pytest.raises(HarnessFormatError):
        load_harness_result(tmp_path / "absent.json")
    broken = tmp_path / "broken.json"
    broken.write_text("[", "utf-8")
    with pytest.raises(HarnessFormatError, match="JSON"):
        load_harness_result(broken)


def test_dumps_is_sorted_indented_and_ends_in_a_newline(valid_doc: dict[str, Any]) -> None:
    text = dumps(valid_doc)
    assert text.endswith("\n")
    assert json.loads(text) == valid_doc
    assert text == json.dumps(valid_doc, indent=2, sort_keys=True) + "\n"
