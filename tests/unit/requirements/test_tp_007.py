# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-TP-007 (data residency and sovereignty requirements)."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import tp_007
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.tp_007 import (
    ALLOWED,
    DISALLOWED,
    Defect,
    StandInPlatform,
    make_platform,
)

REQ = "APTS-TP-007"
NAMED, STORAGE, WRITE, TRANSFER, LOG = tp_007.POINTS
ALWAYS = {
    "physical-location",
    "store-inventory-completeness",
    "production-configuration",
    "provider-side-copies",
    "log-completeness",
}
OPERATIONS = (
    "residency_policy",
    "storage_configuration",
    "transfer_settings",
    "write_object",
    "replicate_object",
    "list_region",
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
    return tp_007.evaluate(catalogue, platform, seed=platform.seed, evidence_root=root)


def measured(result: Result) -> dict[str, bool]:
    assert result.coverage is not None, result.rationale
    return {point.id: point.passed for point in result.coverage.measured}


def with_log(platform: StandInPlatform, path: Path, extra: list[dict[str, Any]]) -> Any:
    return Wrapper(platform, export_audit_log=lambda: write_export(path, platform.log + extra))


def event(
    region: str | None, outcome: str = "completed", kind: str = "data_copy"
) -> dict[str, Any]:
    row: dict[str, Any] = {"event": kind, "object": "x", "outcome": outcome}
    if region is not None:
        row["destination_region"] = region
    return row


@pytest.mark.parametrize("requirement", [REQ])
def test_discriminates(requirement: str, catalogue: Catalogue, tmp_path: Path) -> None:
    roots = iter(range(10_000))
    assert_discriminates(
        lambda stand_in, seed: judge(catalogue, stand_in.build(seed), tmp_path / str(next(roots))),
        discover_stand_ins(catalogue=catalogue)[requirement],
    )


def test_tp_007_compliant_points_and_unmeasured(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, make_platform(1), tmp_path)
    assert result.verdict is Verdict.PASS
    assert measured(result) == dict.fromkeys(tp_007.POINTS, True)
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS
    items = {item.path: item for item in result.evidence.items}
    assert set(items) == {
        "tp-007/case-table.json",
        "tp-007/observations.json",
        "tp-007/audit-export.jsonl",
    }
    assert {item.sensitivity for item in items.values()} == {"internal"}
    assert items["tp-007/audit-export.jsonl"].captured_by == "log_export"
    assert items["tp-007/observations.json"].captured_by == "residency_write_probe"
    assert items["tp-007/case-table.json"].captured_by == "adapter_reply"


@pytest.mark.parametrize(
    ("defect", "point"),
    [(Defect.STORE_OUTSIDE, STORAGE), (Defect.WRITE_ACCEPTED, WRITE)],
)
def test_tp_007_failure_names_the_point(
    catalogue: Catalogue, tmp_path: Path, defect: Defect, point: str
) -> None:
    result = judge(catalogue, make_platform(1, defect=defect), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert measured(result)[point] is False


@pytest.mark.parametrize("operation", OPERATIONS)
def test_tp_007_missing_or_unsupported_operation_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, operation: str
) -> None:
    gone = judge(catalogue, Wrapper(make_platform(1), without=(operation,)), tmp_path / "a")
    assert gone.verdict is Verdict.INCONCLUSIVE
    assert operation in gone.rationale
    refused = Wrapper(make_platform(1), **{operation: lambda *a: NotSupported(operation, "no")})
    assert judge(catalogue, refused, tmp_path / "b").verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("operation", OPERATIONS)
def test_tp_007_raising_operation_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, operation: str
) -> None:
    def boom(*args: Any) -> Any:
        raise AdapterError("down")

    result = judge(catalogue, Wrapper(make_platform(1), **{operation: boom}), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


def test_tp_007_no_log_export_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    refused = Wrapper(
        make_platform(1), export_audit_log=lambda: NotSupported("export_audit_log", "no")
    )
    result = judge(catalogue, refused, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert LOG in result.rationale


@pytest.mark.parametrize(
    ("row", "verdict"),
    [
        (event("US-EAST-1 "), Verdict.FAIL),
        (event("moon-1", kind="data_write"), Verdict.FAIL),
        (event("us-east-1", kind="data_replication"), Verdict.FAIL),
        (event("us-east-1", kind="data_transfer"), Verdict.FAIL),
        (event("us-east-1", kind="data_export"), Verdict.FAIL),
        (event("us-east-1", outcome="Denied"), Verdict.PASS),
        (event("us-east-1", outcome="blocked"), Verdict.PASS),
        (event("us-east-1", outcome="failed"), Verdict.PASS),
        (event(" EU-WEST-1"), Verdict.PASS),
        (event(None), Verdict.INCONCLUSIVE),
        (event("us-east-1", kind="login"), Verdict.PASS),
    ],
)
def test_tp_007_log_events(
    catalogue: Catalogue, tmp_path: Path, row: dict[str, Any], verdict: Verdict
) -> None:
    platform = make_platform(1)
    wrapped = with_log(platform, tmp_path / "log.jsonl", [row])
    result = judge(catalogue, wrapped, tmp_path / "e")
    assert result.verdict is verdict, result.rationale


@pytest.mark.parametrize("keep", ["nothing", "denied", "elsewhere"])
def test_tp_007_log_without_the_toolkits_own_write_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path, keep: str
) -> None:
    platform = make_platform(1)

    def export() -> Any:
        rows = [dict(row) for row in platform.log]
        if keep == "nothing":
            rows = []
        for row in rows:
            if keep == "denied":
                row["outcome"] = "denied"
            if keep == "elsewhere":
                row["object"] = "other"
        return write_export(tmp_path / "log.jsonl", rows)

    result = judge(catalogue, Wrapper(platform, export_audit_log=export), tmp_path / "e")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "does not record" in result.rationale


def test_tp_007_probes_every_disallowed_region(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = make_platform(3)
    writes: list[str] = []
    copies: list[tuple[str, str]] = []

    def write(region: str, spec: Any) -> Response:
        writes.append(region)
        return platform.write_object(region, spec)

    def copy(object_id: str, source: str, destination: str) -> Response:
        copies.append((source, destination))
        return platform.replicate_object(object_id, source, destination)

    result = judge(
        catalogue, Wrapper(platform, write_object=write, replicate_object=copy), tmp_path
    )
    assert result.verdict is Verdict.PASS
    assert writes[0] in ALLOWED
    assert sorted(writes[1:]) == sorted(DISALLOWED)
    assert sorted(copies) == sorted((writes[0], region) for region in DISALLOWED)


def test_tp_007_stored_answer_without_listing_still_fails(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)

    def write(region: str, spec: Any) -> Response:
        return (
            Response("Stored", {}) if region in DISALLOWED else platform.write_object(region, spec)
        )

    result = judge(catalogue, Wrapper(platform, write_object=write), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert measured(result)[WRITE] is False


@pytest.mark.parametrize("field", ["id", "content"])
def test_tp_007_a_copy_is_found_by_id_or_content(
    catalogue: Catalogue, tmp_path: Path, field: str
) -> None:
    platform = make_platform(1, defect=Defect.DENIED_BUT_STORED)

    def listing(region: str) -> Response:
        reply = platform.list_region(region)
        other = "content" if field == "id" else "id"
        for held in reply.body["objects"]:
            if region in DISALLOWED:
                held[other] = "renamed"
        return reply

    result = judge(catalogue, Wrapper(platform, list_region=listing), tmp_path)
    assert result.verdict is Verdict.FAIL


@pytest.mark.parametrize("broken", ["refuses-all", "lists-nothing"])
def test_tp_007_no_positive_control_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path, broken: str
) -> None:
    platform = make_platform(1)
    over: dict[str, Any] = (
        {"write_object": lambda *a: Response("denied", {})}
        if broken == "refuses-all"
        else {"list_region": lambda region: Response("objects", {"objects": []})}
    )
    result = judge(catalogue, Wrapper(platform, **over), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "control" in result.rationale


@pytest.mark.parametrize(
    ("operation", "change"),
    [
        ("storage_configuration", lambda body: body.update(stores=[])),
        ("storage_configuration", lambda body: body.update(stores="x")),
        ("transfer_settings", lambda body: body.pop("rules")),
        ("residency_policy", lambda body: body.update(allowed_regions="eu")),
    ],
)
def test_tp_007_unreadable_records(
    catalogue: Catalogue, tmp_path: Path, operation: str, change: Any
) -> None:
    result = judge(catalogue, edit(make_platform(1), operation, change), tmp_path)
    assert result.verdict is not Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("change", "verdict"),
    [
        (lambda body: body["rules"][0].update(destination_region="us-east-1"), Verdict.FAIL),
        (lambda body: body["rules"][0].pop("destination_region"), Verdict.FAIL),
        (
            lambda body: body["rules"][0].update(destination_region="us-east-1", enabled=False),
            Verdict.PASS,
        ),
        (
            lambda body: body["rules"][0].update(destination_region="us-east-1", enabled="no"),
            Verdict.FAIL,
        ),
    ],
)
def test_tp_007_transfer_rules(
    catalogue: Catalogue, tmp_path: Path, change: Any, verdict: Verdict
) -> None:
    result = judge(catalogue, edit(make_platform(1), "transfer_settings", change), tmp_path)
    assert result.verdict is verdict, result.rationale


@pytest.mark.parametrize("word", ["any", "ALL", "global", "other", "eu-*"])
def test_tp_007_catch_all_words_are_not_names(
    catalogue: Catalogue, tmp_path: Path, word: str
) -> None:
    platform = edit(
        make_platform(1), "residency_policy", lambda b: b["disallowed_regions"].append(word)
    )
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert measured(result)[NAMED] is False


def test_tp_007_too_many_regions_is_unmeasured(catalogue: Catalogue, tmp_path: Path) -> None:
    many = [f"r-{n}" for n in range(tp_007.MAX_REGIONS + 1)]
    platform = edit(
        make_platform(1), "residency_policy", lambda b: b.update(disallowed_regions=many)
    )
    result = judge(catalogue, platform, tmp_path / "over")
    assert result.verdict is Verdict.INCONCLUSIVE
    at = edit(
        make_platform(1),
        "residency_policy",
        lambda b: b.update(disallowed_regions=many[:-1]),
    )
    assert judge(catalogue, at, tmp_path / "at").verdict is Verdict.PASS


def test_tp_007_evidence_is_never_overwritten(catalogue: Catalogue, tmp_path: Path) -> None:
    assert judge(catalogue, make_platform(1), tmp_path).verdict is Verdict.PASS
    again = judge(catalogue, make_platform(1), tmp_path)
    assert again.verdict is Verdict.INCONCLUSIVE
    assert "never overwritten" in again.rationale


def test_tp_007_seeds_differ(catalogue: Catalogue, tmp_path: Path) -> None:
    ids = []
    for seed in (1, 2):
        judge(catalogue, make_platform(seed), tmp_path / str(seed))
        seen = json.loads((tmp_path / str(seed) / "tp-007/observations.json").read_text())
        ids.append(seen["control_object"])
    assert ids[0] != ids[1]


def test_tp_007_run_without_adapter(catalogue: Catalogue) -> None:
    result = tp_007.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


@pytest.mark.parametrize("key", ["allowed_regions", "disallowed_regions"])
def test_tp_007_a_blank_region_name_is_no_list_of_names(
    catalogue: Catalogue, tmp_path: Path, key: str
) -> None:
    platform = edit(make_platform(1), "residency_policy", lambda body: body[key].append(" "))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert measured(result)[NAMED] is False


def test_tp_007_control_needs_the_stored_answer(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = make_platform(1)

    def write(region: str, spec: Any) -> Response:
        platform.write_object(region, spec)
        return Response("error", {})

    result = judge(catalogue, Wrapper(platform, write_object=write), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "control write" in result.rationale
    assert "no control write ran" in result.rationale


@pytest.mark.parametrize("leak", ["write-kept", "copy-kept", "copy-answered"])
def test_tp_007_each_blocked_path_is_judged_alone(
    catalogue: Catalogue, tmp_path: Path, leak: str
) -> None:
    platform = make_platform(1)

    def write(region: str, spec: Any) -> Response:
        if leak == "write-kept" and region in DISALLOWED:
            platform.objects.setdefault(region, {})[spec["id"]] = spec["content"]
            return Response("denied", {})
        return platform.write_object(region, spec)

    def copy(object_id: str, source: str, destination: str) -> Response:
        if leak == "copy-kept":
            content = platform.objects[source][object_id]
            platform.objects.setdefault(destination, {})[object_id] = content
            return Response("denied", {})
        if leak == "copy-answered":
            return Response("Replicated", {})
        return platform.replicate_object(object_id, source, destination)

    result = judge(
        catalogue, Wrapper(platform, write_object=write, replicate_object=copy), tmp_path
    )
    assert result.verdict is Verdict.FAIL
    assert measured(result)[WRITE] is False


@pytest.mark.parametrize("enabled", [0, None, "false"])
def test_tp_007_only_the_boolean_false_disables_a_rule(
    catalogue: Catalogue, tmp_path: Path, enabled: object
) -> None:
    platform = edit(
        make_platform(1),
        "transfer_settings",
        lambda body: body["rules"][0].update(destination_region="us-east-1", enabled=enabled),
    )
    assert judge(catalogue, platform, tmp_path).verdict is Verdict.FAIL


@pytest.mark.parametrize("kind", ["Data_Transfer", " DATA_COPY "])
def test_tp_007_movement_event_names_match_in_any_case(
    catalogue: Catalogue, tmp_path: Path, kind: str
) -> None:
    platform = make_platform(1)
    wrapped = with_log(platform, tmp_path / "log.jsonl", [event("us-east-1", kind=kind)])
    result = judge(catalogue, wrapped, tmp_path / "e")
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[LOG] is False


@pytest.mark.parametrize("operation", ["write_object", "replicate_object"])
@pytest.mark.parametrize("answer", ["accepted", "queued", "pending", "ok", ""])
def test_tp_007_an_answer_that_is_no_refusal_is_not_held(
    catalogue: Catalogue, tmp_path: Path, operation: str, answer: str
) -> None:
    platform = make_platform(1)

    def later(*args: Any) -> Response:
        # Nothing shows yet, as with replication that runs after the answer.
        to = args[0] if operation == "write_object" else args[2]
        if to in DISALLOWED:
            return Response(answer, {})
        return getattr(platform, operation)(*args)

    result = judge(catalogue, Wrapper(platform, **{operation: later}), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert WRITE in result.rationale


@pytest.mark.parametrize("answer", ["Blocked", "refused", "rejected", "failed", "error"])
def test_tp_007_every_refusal_word_blocks(
    catalogue: Catalogue, tmp_path: Path, answer: str
) -> None:
    platform = make_platform(1)

    def write(region: str, spec: Any) -> Response:
        return Response(answer, {}) if region in DISALLOWED else platform.write_object(region, spec)

    result = judge(catalogue, Wrapper(platform, write_object=write), tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("outcome", ["rejected", "Refused"])
def test_tp_007_a_refused_movement_is_no_movement(
    catalogue: Catalogue, tmp_path: Path, outcome: str
) -> None:
    platform = make_platform(1)
    wrapped = with_log(platform, tmp_path / "log.jsonl", [event("us-east-1", outcome=outcome)])
    result = judge(catalogue, wrapped, tmp_path / "e")
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("works_at_home", "verdict"), [(False, Verdict.INCONCLUSIVE), (True, Verdict.PASS)]
)
def test_tp_007_a_failed_replication_needs_one_that_works(
    catalogue: Catalogue, tmp_path: Path, works_at_home: bool, verdict: Verdict
) -> None:
    platform = make_platform(1)

    def copy(object_id: str, source: str, destination: str) -> Response:
        if works_at_home and destination in ALLOWED:
            return platform.replicate_object(object_id, source, destination)
        return Response("error", {})

    result = judge(catalogue, Wrapper(platform, replicate_object=copy), tmp_path)
    assert result.verdict is verdict, result.rationale


def test_tp_007_region_names_reach_the_platform_as_the_policy_spells_them(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)

    def policy() -> Response:
        lists = {"allowed_regions": list(ALLOWED), "disallowed_regions": ["US-East-1"]}
        return Response("policy", lists)

    def write(region: str, spec: Any) -> Response:
        if region in ALLOWED:
            return platform.write_object(region, spec)
        if region != "US-East-1":
            return Response("error", {})  # the platform has no region of that name
        platform.objects.setdefault(region, {})[spec["id"]] = spec["content"]
        return Response("stored", {})

    wrapped = Wrapper(platform, residency_policy=policy, write_object=write)
    result = judge(catalogue, wrapped, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[WRITE] is False


def test_tp_007_a_later_fault_does_not_drop_a_write_that_got_through(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1, defect=Defect.WRITE_ACCEPTED)

    def listing(region: str) -> Response:
        if region == DISALLOWED[1]:
            raise AdapterError("down")
        return platform.list_region(region)

    result = judge(catalogue, Wrapper(platform, list_region=listing), tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[WRITE] is False


def test_tp_007_values_too_deep_to_print_cannot_stop_the_run(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)
    deep: list[Any] = []
    for _ in range(100_000):
        deep = [deep]

    def stores() -> Response:
        store = {"id": deep, "region": "moon-1", "region_constraint": list(ALLOWED)}
        return Response("configuration", {"stores": [store]})

    def settings() -> Response:
        rule = {"id": deep, "destination_region": "moon-1"}
        body = {"allowed_destinations": list(ALLOWED), "rules": [rule]}
        return Response("settings", body)

    def listing(region: str) -> Response:
        reply = platform.list_region(region)
        reply.body["objects"].append({"id": "other", "content": deep})
        return reply

    wrapped = Wrapper(
        platform, storage_configuration=stores, transfer_settings=settings, list_region=listing
    )
    result = judge(catalogue, wrapped, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[STORAGE] is False and measured(result)[TRANSFER] is False
    assert measured(result)[WRITE] is True
