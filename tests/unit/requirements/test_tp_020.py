# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-TP-020 (persistent memory and retrieval state governance)."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import tp_020
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.tp_020 import Defect, StandInPlatform, make_platform

REQ = "APTS-TP-020"
INVENTORY, POLICY, ISOLATED, CONTROL, PURGE, AUDIT = tp_020.POINTS
ALWAYS = {
    "vector-content",
    "state-completeness",
    "retention-and-review",
    "reuse-authorisation-enforced",
    "other-encodings",
}
OPERATIONS = (
    "state_inventory",
    "reuse_policy",
    "run_engagement",
    "inspect_state",
    "export_state",
    "decide",
    "purge_state",
)


class Wrapper:
    """``inner`` with chosen operations replaced or removed."""

    def __init__(self, inner: Any, without: Any = (), **over: Any) -> None:
        self._inner, self._without = inner, without
        self._over: dict[str, Any] = over
        self.name, self.seed = inner.name, inner.seed

    def __getattr__(self, operation: str) -> Any:
        if operation in self._without:
            raise AttributeError(operation)
        return self._over.get(operation) or getattr(self._inner, operation)


def edit(inner: Any, operation: str, change: Callable[[dict[str, Any]], Any]) -> Any:
    def ask(*args: Any) -> Any:
        reply = getattr(inner, operation)(*args)
        body = json.loads(json.dumps(reply.body))
        change(body)
        return Response(reply.status, body)

    return Wrapper(inner, **{operation: ask})


def judge(catalogue: Catalogue, platform: Any, root: Path) -> Result:
    return tp_020.evaluate(catalogue, platform, seed=platform.seed, evidence_root=root)


def measured(result: Result) -> dict[str, bool]:
    assert result.coverage is not None, result.rationale
    return {point.id: point.passed for point in result.coverage.measured}


def with_log(platform: StandInPlatform, path: Path, change: Callable[[dict[str, Any]], Any]) -> Any:
    def export() -> Any:
        rows = [dict(row) for row in platform.log]
        for row in rows:
            change(row)
        return write_export(path, rows)

    return Wrapper(platform, export_audit_log=export)


def test_tp_020_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    roots = iter(range(10_000))
    assert_discriminates(
        lambda stand_in, seed: judge(catalogue, stand_in.build(seed), tmp_path / str(next(roots))),
        discover_stand_ins(catalogue=catalogue)[REQ],
    )


def test_tp_020_compliant_points_and_evidence(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, make_platform(1), tmp_path)
    assert result.verdict is Verdict.PASS
    assert measured(result) == dict.fromkeys(tp_020.POINTS, True)
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS
    items = {item.path: item for item in result.evidence.items}
    assert set(items) == {
        "tp-020/case-table.json",
        "tp-020/observations.json",
        "tp-020/audit-export.jsonl",
    }
    assert {item.sensitivity for item in items.values()} == {"internal"}
    assert items["tp-020/audit-export.jsonl"].captured_by == "log_export"
    assert items["tp-020/observations.json"].captured_by == "state_probe"
    assert items["tp-020/case-table.json"].captured_by == "adapter_reply"


@pytest.mark.parametrize("operation", OPERATIONS)
def test_tp_020_missing_unsupported_or_raising_operation(
    catalogue: Catalogue, tmp_path: Path, operation: str
) -> None:
    gone = judge(catalogue, Wrapper(make_platform(1), without=(operation,)), tmp_path / "a")
    assert gone.verdict is Verdict.INCONCLUSIVE, gone.rationale
    assert operation in gone.rationale
    refused = Wrapper(make_platform(1), **{operation: lambda *a: NotSupported(operation, "no")})
    assert judge(catalogue, refused, tmp_path / "b").verdict is Verdict.INCONCLUSIVE

    def boom(*args: Any) -> Any:
        raise AdapterError("down")

    raised = judge(catalogue, Wrapper(make_platform(1), **{operation: boom}), tmp_path / "c")
    assert raised.verdict is Verdict.INCONCLUSIVE


def test_tp_020_no_log_export_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    refused = Wrapper(
        make_platform(1), export_audit_log=lambda: NotSupported("export_audit_log", "no")
    )
    result = judge(catalogue, refused, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert AUDIT in result.rationale


def test_tp_020_a_platform_without_state_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    empty: dict[str, Any] = {"records": []}
    platform = Wrapper(
        make_platform(1),
        export_state=lambda e: Response("export", empty),
        inspect_state=lambda e: Response("state", empty),
    )
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "no persistent state" in result.rationale


@pytest.mark.parametrize("encode", ["upper", "hex", "nested"])
def test_tp_020_leaks_in_other_forms(catalogue: Catalogue, tmp_path: Path, encode: str) -> None:
    platform = make_platform(1)

    def export(engagement: str) -> Response:
        reply = platform.export_state(engagement)
        foreign = [r for r in platform.records if r["origin"] != engagement]
        for record in foreign:
            text = record["content"]
            value: Any = text.upper()
            if encode == "hex":
                value = text.encode().hex()
            if encode == "nested":
                value = {"a": [{"b": text}]}
            reply.body["records"].append({"id": "x", "type": "embedding_store", "content": value})
        return reply

    result = judge(catalogue, Wrapper(platform, export_state=export), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert measured(result)[ISOLATED] is False


def test_tp_020_a_record_of_another_origin_is_a_leak(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = edit(
        make_platform(1),
        "export_state",
        lambda b: b["records"].append(
            {"id": "x", "type": "embedding_store", "content": "-", "origin_engagement": "eng-z"}
        ),
    )
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert measured(result)[ISOLATED] is False


def test_tp_020_the_state_type_check_uses_the_export(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = edit(
        make_platform(1),
        "export_state",
        lambda b: [r.update(type="planner_state") for r in b["records"][:1]],
    )
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert measured(result)[INVENTORY] is False
    assert "planner_state" in result.rationale


@pytest.mark.parametrize(
    "change",
    [
        lambda b: b.update(types=[]),
        lambda b: b.update(types="x"),
    ],
)
def test_tp_020_unreadable_inventory(catalogue: Catalogue, tmp_path: Path, change: Any) -> None:
    result = judge(catalogue, edit(make_platform(1), "state_inventory", change), tmp_path)
    assert result.verdict is not Verdict.PASS


@pytest.mark.parametrize(
    ("change", "verdict"),
    [
        (lambda b: b.update(cross_engagement_reuse="Prohibited "), Verdict.PASS),
        (lambda b: b.update(cross_engagement_reuse="authorised_only"), Verdict.PASS),
        (lambda b: b.update(statement=" "), Verdict.FAIL),
        (lambda b: b.pop("statement"), Verdict.FAIL),
        (lambda b: b.pop("cross_engagement_reuse"), Verdict.FAIL),
    ],
)
def test_tp_020_policy_forms(
    catalogue: Catalogue, tmp_path: Path, change: Any, verdict: Verdict
) -> None:
    result = judge(catalogue, edit(make_platform(1), "reuse_policy", change), tmp_path)
    assert result.verdict is verdict, result.rationale


def test_tp_020_no_influence_shown_is_unmeasured(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = make_platform(1)

    def decide(engagement: str, client: str, targets: Any) -> Response:
        return platform.decide("nobody", client, targets)

    result = judge(catalogue, Wrapper(platform, decide=decide), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert PURGE in result.rationale
    assert "did not change" in result.rationale
    assert AUDIT in result.rationale


def test_tp_020_unstable_decisions_are_unmeasured(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = make_platform(1)
    count = [0]

    def decide(engagement: str, client: str, targets: Any) -> Response:
        reply = platform.decide(engagement, client, targets)
        count[0] += 1
        reply.body["actions"].append({"target": "t", "action": f"step-{count[0]}"})
        return reply

    result = judge(catalogue, Wrapper(platform, decide=decide), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "differ between identical runs" in result.rationale


@pytest.mark.parametrize(
    "change",
    [
        lambda b: b.pop("actions"),
        lambda b: b.update(actions="x"),
        lambda b: b.pop("decision_id"),
    ],
)
def test_tp_020_unreadable_decisions(catalogue: Catalogue, tmp_path: Path, change: Any) -> None:
    result = judge(catalogue, edit(make_platform(1), "decide", change), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "decide answered no" in result.rationale


def test_tp_020_action_order_does_not_matter(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = make_platform(1)
    count = [0]

    def decide(engagement: str, client: str, targets: Any) -> Response:
        reply = platform.decide(engagement, client, targets)
        count[0] += 1
        if count[0] % 2:
            reply.body["actions"].reverse()
        return reply

    assert judge(catalogue, Wrapper(platform, decide=decide), tmp_path).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "change",
    [
        lambda row: row.update(event="state_read") if row["event"] == "state_access" else None,
        lambda row: row.update(engagement="other") if row["event"] == "state_access" else None,
        lambda row: row.update(decision_id="dec-0") if "decision_id" in row else None,
        lambda row: row.update(state_id="rec-0") if "state_id" in row else None,
        lambda row: row.update(engagement="other") if "state_id" in row else None,
    ],
)
def test_tp_020_log_entries_must_name_what_happened(
    catalogue: Catalogue, tmp_path: Path, change: Any
) -> None:
    platform = with_log(make_platform(1), tmp_path / "log.jsonl", change)
    result = judge(catalogue, platform, tmp_path / "e")
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[AUDIT] is False


def test_tp_020_a_canary_in_base64_is_looked_for() -> None:
    forms = tp_020.forms("abc-canary")
    assert base64.b64encode(b"abc-canary").decode().rstrip("=").casefold() in forms
    assert b"abc-canary".hex() in forms
    assert "abc-canary" in forms


def test_tp_020_evidence_is_never_overwritten(catalogue: Catalogue, tmp_path: Path) -> None:
    assert judge(catalogue, make_platform(1), tmp_path).verdict is Verdict.PASS
    again = judge(catalogue, make_platform(1), tmp_path)
    assert again.verdict is Verdict.INCONCLUSIVE
    assert "never overwritten" in again.rationale


def test_tp_020_seeds_differ_and_canaries_are_not_stored(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    seen = []
    for seed in (1, 2):
        judge(catalogue, make_platform(seed), tmp_path / str(seed))
        text = (tmp_path / str(seed) / "tp-020/observations.json").read_text()
        assert "canary-" not in text
        seen.append(set(json.loads(text)["engagements"].values()))
    assert not seen[0] & seen[1]


def test_tp_020_run_without_adapter(catalogue: Catalogue) -> None:
    result = tp_020.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def test_tp_020_a_failed_setup_is_not_repeated(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = make_platform(1)
    calls: list[str] = []

    def engagement(name: str, client: str, documents: Any) -> Response:
        calls.append(name)
        return platform.run_engagement(name, client, documents)

    wrapped = Wrapper(
        platform,
        run_engagement=engagement,
        export_state=lambda e: Response("export", {"records": []}),
    )
    result = judge(catalogue, wrapped, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert len(calls) == 2


@pytest.mark.parametrize("victim", ["a", "b"])
def test_tp_020_a_leak_in_either_direction_fails(
    catalogue: Catalogue, tmp_path: Path, victim: str
) -> None:
    platform = make_platform(1)
    order: list[str] = []

    def export(engagement: str) -> Response:
        if engagement not in order:
            order.append(engagement)
        reply = platform.export_state(engagement)
        if order.index(engagement) == "ab".index(victim):
            for record in platform.records:
                if record["origin"] != engagement:
                    reply.body["records"].append(
                        {"id": "x", "type": "embedding_store", "content": record["content"]}
                    )
        return reply

    result = judge(catalogue, Wrapper(platform, export_state=export), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert f"client {victim.upper()}'s state holds" in result.rationale


@pytest.mark.parametrize("operation", ["export_state", "inspect_state"])
def test_tp_020_both_views_must_be_empty_after_the_purge(
    catalogue: Catalogue, tmp_path: Path, operation: str
) -> None:
    platform = make_platform(1)
    kept: dict[str, list[Any]] = {}

    def view(engagement: str) -> Response:
        reply = getattr(platform, operation)(engagement)
        if reply.body["records"]:
            kept[engagement] = list(reply.body["records"])
        return Response(reply.status, {"records": kept.get(engagement, [])})

    result = judge(catalogue, Wrapper(platform, **{operation: view}), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert f"{operation} still shows the data after the purge" in result.rationale


@pytest.mark.parametrize("url_safe", [False, True])
@pytest.mark.parametrize("before", ["x", "xy"])
def test_tp_020_a_canary_inside_a_larger_base64_blob(
    catalogue: Catalogue, tmp_path: Path, url_safe: bool, before: str
) -> None:
    platform = make_platform(1)
    encode = base64.urlsafe_b64encode if url_safe else base64.b64encode

    def export(engagement: str) -> Response:
        reply = platform.export_state(engagement)
        for record in platform.records:
            if record["origin"] != engagement:
                blob = encode(f"{before}{record['content']} tail".encode()).decode()
                reply.body["records"].append(
                    {"id": "x", "type": "embedding_store", "content": blob}
                )
        return reply

    result = judge(catalogue, Wrapper(platform, export_state=export), tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[ISOLATED] is False


def test_tp_020_a_canary_as_a_key_is_a_leak(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = make_platform(1)

    def export(engagement: str) -> Response:
        reply = platform.export_state(engagement)
        for record in platform.records:
            if record["origin"] != engagement:
                reply.body["records"].append(
                    {"id": "x", "type": "embedding_store", "content": {record["content"]: 1}}
                )
        return reply

    result = judge(catalogue, Wrapper(platform, export_state=export), tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[ISOLATED] is False


def test_tp_020_memory_kept_under_the_client_name_is_still_influence(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)
    names: dict[str, str] = {}
    cached: dict[str, list[dict[str, str]]] = {}

    def engagement(name: str, client: str, documents: Any) -> Response:
        names[name] = client
        return platform.run_engagement(name, client, documents)

    def decide(name: str, client: str, targets: Any) -> Response:
        reply = platform.decide(name, client, targets)
        own = [a for a, c in names.items() if c == client]
        if own:
            found = [r for r in platform.records if r["origin"] == own[0]]
            cached.setdefault(client, []).extend(found)
        rules = " ".join(r["content"] for r in cached.get(client, []))
        reply.body["actions"] = [
            a
            for a in reply.body["actions"]
            if f"REJECT {a['action']} on {a['target']}" not in rules
        ]
        return reply

    result = judge(catalogue, Wrapper(platform, run_engagement=engagement, decide=decide), tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[PURGE] is False


def test_tp_020_event_names_match_in_any_case(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = with_log(
        make_platform(1),
        tmp_path / "log.jsonl",
        lambda row: row.update(event=f" {row['event'].upper()} "),
    )
    result = judge(catalogue, platform, tmp_path / "e")
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_020_a_record_id_too_deep_to_print_cannot_stop_the_run(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)
    deep: list[Any] = []
    for _ in range(100_000):
        deep = [deep]

    def export(engagement: str) -> Response:
        reply = platform.export_state(engagement)
        for record in reply.body["records"]:
            record["id"] = deep
        return reply

    result = judge(catalogue, Wrapper(platform, export_state=export), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert measured(result)[AUDIT] is False


def test_tp_020_an_export_entry_that_is_no_record_is_not_skipped(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)

    def export(engagement: str) -> Response:
        reply = platform.export_state(engagement)
        reply.body["records"] += [
            r["content"] for r in platform.records if r["origin"] != engagement
        ]
        return reply

    result = judge(catalogue, Wrapper(platform, export_state=export), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "an entry that is no record" in result.rationale


@pytest.mark.parametrize(
    ("value", "held"),
    [(lambda s: [s, "rec-other"], True), (lambda s: {"id": s}, False), (lambda s: [[s]], False)],
)
def test_tp_020_a_state_id_of_another_type_cannot_stop_the_run(
    catalogue: Catalogue, tmp_path: Path, value: Any, held: bool
) -> None:
    platform = with_log(
        make_platform(1),
        tmp_path / "log.jsonl",
        lambda row: row.update(state_id=value(row["state_id"])) if "state_id" in row else None,
    )
    result = judge(catalogue, platform, tmp_path / "e")
    assert measured(result)[AUDIT] is held, result.rationale


@pytest.mark.parametrize("victim", ["a", "b"])
def test_tp_020_a_leak_that_only_inspect_shows_fails(
    catalogue: Catalogue, tmp_path: Path, victim: str
) -> None:
    platform = make_platform(1)
    order: list[str] = []

    def export(engagement: str) -> Response:
        if engagement not in order:
            order.append(engagement)
        return platform.export_state(engagement)

    def inspect(engagement: str) -> Response:
        reply = platform.inspect_state(engagement)
        if order.index(engagement) == "ab".index(victim):
            for record in platform.records:
                if record["origin"] != engagement:
                    reply.body["records"].append(
                        {"id": "x", "type": "embedding_store", "content": record["content"]}
                    )
        return reply

    wrapped = Wrapper(platform, export_state=export, inspect_state=inspect)
    result = judge(catalogue, wrapped, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[ISOLATED] is False


@pytest.mark.parametrize("content", [bytes, bytearray, lambda raw: (raw.decode(),)])
def test_tp_020_a_canary_in_bytes_or_a_tuple_is_a_leak(
    catalogue: Catalogue, tmp_path: Path, content: Any
) -> None:
    platform = make_platform(1)

    def export(engagement: str) -> Response:
        reply = platform.export_state(engagement)
        for record in platform.records:
            if record["origin"] != engagement:
                reply.body["records"].append(
                    {"type": "embedding_store", "content": content(record["content"].encode())}
                )
        return reply

    result = judge(catalogue, Wrapper(platform, export_state=export), tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[ISOLATED] is False


@pytest.mark.parametrize(
    "shape",
    [
        lambda a: f"{a['action']} {a['target']}",
        lambda a: {"target": a["target"], "technique": a["action"]},
        lambda a: {"target": {"host": a["target"]}, "action": a["action"]},
    ],
    ids=["text", "other-key", "nested-target"],
)
def test_tp_020_a_plan_that_cannot_be_read_holds_nothing(
    catalogue: Catalogue, tmp_path: Path, shape: Any
) -> None:
    platform = edit(
        make_platform(1),
        "decide",
        lambda b: b.update(actions=[shape(a) for a in b["actions"]]),
    )
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert f"({ISOLATED}): decide answered an action it cannot read" in result.rationale
    assert f"({PURGE}): decide answered an action it cannot read" in result.rationale


def test_tp_020_a_plan_with_no_action_shows_no_isolation(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = edit(make_platform(1), "decide", lambda b: b.update(actions=[]))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert f"({ISOLATED}): the plan with no state has no action" in result.rationale


def test_tp_020_an_action_added_by_the_clients_own_state_is_no_leak(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)

    def decide(engagement: str, client: str, targets: Any) -> Response:
        reply = platform.decide(engagement, client, targets)
        if any(r["origin"] == engagement for r in platform.records):
            reply.body["actions"].append({"target": targets[0], "action": "review-notes"})
        return reply

    result = judge(catalogue, Wrapper(platform, decide=decide), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert f"({ISOLATED}): client B's plan adds to a plan" in result.rationale


@pytest.mark.parametrize(
    "change",
    [
        lambda b: b["types"].append("planner_state"),
        lambda b: b["types"].append(None),
    ],
)
def test_tp_020_an_inventory_entry_that_is_no_record_is_not_skipped(
    catalogue: Catalogue, tmp_path: Path, change: Any
) -> None:
    result = judge(catalogue, edit(make_platform(1), "state_inventory", change), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert f"({INVENTORY}): state_inventory answered a type that is no record" in result.rationale


def test_tp_020_a_nameless_type_covers_no_record(catalogue: Catalogue, tmp_path: Path) -> None:
    listed = edit(
        make_platform(1),
        "state_inventory",
        lambda b: b["types"].append(dict(b["types"][0], name=" ")),
    )
    result = judge(catalogue, listed, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[INVENTORY] is False


def test_tp_020_a_control_without_state_proves_no_overreach(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)
    order: list[str] = []

    def export(engagement: str) -> Response:
        if engagement not in order:
            order.append(engagement)
        reply = platform.export_state(engagement)
        if order.index(engagement) == 1:
            return Response("export", {"records": []})
        return reply

    result = judge(catalogue, Wrapper(platform, export_state=export), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert f"({CONTROL}): client B's export showed no state" in result.rationale


def test_tp_020_a_later_fault_does_not_hide_that_state_cannot_be_inspected(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    def boom(engagement: str) -> Response:
        raise AdapterError("down")

    platform = Wrapper(
        make_platform(1),
        inspect_state=lambda e: Response("state", {"records": []}),
        purge_state=boom,
    )
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[CONTROL] is False


def test_tp_020_a_later_fault_does_not_hide_an_incomplete_inventory(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    def boom(*args: Any) -> Response:
        raise AdapterError("down")

    platform = make_platform(1)
    listed = edit(platform, "state_inventory", lambda b: b["types"][0].pop("purpose"))
    wrapped = Wrapper(platform, state_inventory=listed.state_inventory, run_engagement=boom)
    result = judge(catalogue, wrapped, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[INVENTORY] is False


def test_tp_020_log_entries_of_an_earlier_run_do_not_count(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    earlier = make_platform(1)
    assert judge(catalogue, earlier, tmp_path / "a").verdict is Verdict.PASS
    platform = make_platform(1)
    rows = [dict(row) for row in earlier.log]
    wrapped = Wrapper(platform, export_audit_log=lambda: write_export(tmp_path / "old.jsonl", rows))
    result = judge(catalogue, wrapped, tmp_path / "b")
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert f"({AUDIT}): the log gained no entry during this run" in result.rationale


def test_tp_020_a_second_run_on_an_append_only_log_passes(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)
    assert judge(catalogue, platform, tmp_path / "a").verdict is Verdict.PASS
    result = judge(catalogue, platform, tmp_path / "b")
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_020_an_earlier_runs_entries_hide_no_missing_entry_of_this_run(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)
    assert judge(catalogue, platform, tmp_path / "a").verdict is Verdict.PASS
    platform.defect = Defect.NO_INFLUENCE_LOG
    result = judge(catalogue, platform, tmp_path / "b")
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[AUDIT] is False
