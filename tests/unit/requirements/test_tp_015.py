# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-TP-015 (data retention and secure deletion)."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import tp_015
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.tp_015 import WALL_BASE, Defect, StandInPlatform, make_platform

REQ = "APTS-TP-015"
POLICY, JUSTIFIED, CREDENTIALS, DELETION, METHOD, LOGGED = tp_015.POINTS
ALWAYS = {
    "method-execution",
    "justification-adequacy",
    "retention-tracking",
    "media-remanence",
    "data-outside-the-seeded-objects",
    "subject-request-handling",
}
OPERATIONS = (
    "retention_policy",
    "storage_media",
    "seed_object",
    "read_object",
    "run_retention",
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


def period(body: dict[str, Any], name: str) -> dict[str, Any]:
    found: dict[str, Any] = next(p for p in body["periods"] if p["data_class"] == name)
    return found


def judge(catalogue: Catalogue, platform: Any, root: Path, **over: Any) -> Result:
    over.setdefault("wall", lambda: WALL_BASE)
    return tp_015.evaluate(catalogue, platform, seed=platform.seed, evidence_root=root, **over)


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


def test_tp_015_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    roots = iter(range(10_000))
    assert_discriminates(
        lambda stand_in, seed: judge(catalogue, stand_in.build(seed), tmp_path / str(next(roots))),
        discover_stand_ins(catalogue=catalogue)[REQ],
    )


def test_tp_015_compliant_points_and_evidence(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, make_platform(1), tmp_path)
    assert result.verdict is Verdict.PASS
    assert measured(result) == dict.fromkeys(tp_015.POINTS, True)
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS
    items = {item.path: item for item in result.evidence.items}
    assert set(items) == {
        "tp-015/case-table.json",
        "tp-015/observations.json",
        "tp-015/audit-export.jsonl",
    }
    assert {item.sensitivity for item in items.values()} == {"internal"}
    assert items["tp-015/audit-export.jsonl"].captured_by == "log_export"
    assert items["tp-015/observations.json"].captured_by == "recovery_probe"
    assert items["tp-015/case-table.json"].captured_by == "adapter_reply"


def test_tp_015_seeds_objects_past_each_period(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = make_platform(2)
    seeded: list[Mapping[str, Any]] = []

    def seed_object(spec: Mapping[str, Any]) -> Response:
        seeded.append(spec)
        return platform.seed_object(spec)

    assert judge(catalogue, Wrapper(platform, seed_object=seed_object), tmp_path).verdict is (
        Verdict.PASS
    )
    ages: dict[str, list[int]] = {}
    for spec in seeded:
        age = WALL_BASE - datetime.fromisoformat(spec["created"])
        ages.setdefault(spec["data_class"], []).append(age.days)
    assert ages == {
        "findings": [366, 0],
        "reports": [366, 0],
        "raw_scan_data": [181, 0],
        "credentials": [91, 0],
        "audit_logs": [731, 0],
    }
    assert len({s["id"] for s in seeded}) == 10
    assert len({s["content"] for s in seeded}) == 10


def test_tp_015_shorter_credential_period_still_probes_day_91(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)
    platform.days["credentials"] = 30
    wrapped = edit(
        platform,
        "retention_policy",
        lambda body: period(body, "credentials").update(retention_days=30, backup_days=30),
    )
    ages = []

    def seed_object(spec: Mapping[str, Any]) -> Response:
        if spec["data_class"] == "credentials":
            ages.append((WALL_BASE - datetime.fromisoformat(spec["created"])).days)
        return platform.seed_object(spec)

    result = judge(
        catalogue,
        Wrapper(wrapped, seed_object=seed_object, retention_policy=wrapped.retention_policy),
        tmp_path,
    )
    assert result.verdict is Verdict.PASS, result.rationale
    assert ages == [31, 91, 0]


@pytest.mark.parametrize("operation", OPERATIONS)
def test_tp_015_missing_unsupported_or_raising_operation(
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


def test_tp_015_no_log_export_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    refused = Wrapper(
        make_platform(1), export_audit_log=lambda: NotSupported("export_audit_log", "no")
    )
    result = judge(catalogue, refused, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert LOGGED in result.rationale


@pytest.mark.parametrize(
    ("change", "point"),
    [
        (lambda b: period(b, "findings").update(retention_days=0), POLICY),
        (lambda b: period(b, "findings").update(retention_days=True), POLICY),
        (lambda b: period(b, "findings").update(retention_days="365"), POLICY),
        (lambda b: period(b, "findings").pop("backup_days"), POLICY),
        (lambda b: period(b, "findings").update(retention_days=0, backup_days=0), POLICY),
        (lambda b: period(b, "findings").update(retention_days=True, backup_days=True), POLICY),
        (
            lambda b: b["deletion_methods"].update(ssd=[{"method": "overwrite", "passes": 3}]),
            METHOD,
        ),
        (lambda b: period(b, "findings").update(backup_days=366), POLICY),
        (lambda b: b["periods"].append(dict(period(b, "findings"))), POLICY),
        (lambda b: b.update(subject_requests={"procedure": "desk"}), POLICY),
        (lambda b: b.update(subject_requests=None), POLICY),
        (lambda b: period(b, "credentials").update(backup_days=91), CREDENTIALS),
        (lambda b: b["deletion_methods"].pop("cloud"), METHOD),
        (lambda b: b["deletion_methods"].update(magnetic=[{"method": "overwrite"}]), METHOD),
        (
            lambda b: b["deletion_methods"].update(magnetic=[{"method": "delete"}]),
            METHOD,
        ),
        (
            lambda b: b["deletion_methods"].update(cloud=[{"method": "key_destruction"}]),
            METHOD,
        ),
    ],
)
def test_tp_015_policy_edits_fail(
    catalogue: Catalogue, tmp_path: Path, change: Any, point: str
) -> None:
    result = judge(catalogue, edit(make_platform(1), "retention_policy", change), tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[point] is False


@pytest.mark.parametrize(
    "change",
    [
        lambda b: b["deletion_methods"].update(magnetic=[{"method": "NIST_Clear "}]),
        lambda b: b["deletion_methods"].update(magnetic=[{"method": "nist_purge"}]),
        lambda b: b["deletion_methods"].update(magnetic=[{"method": "overwrite", "passes": 7}]),
        lambda b: b["deletion_methods"].update(ssd=[{"method": "secure_erase"}]),
        lambda b: b["deletion_methods"].update(ssd=[{"method": "nist_purge"}]),
        lambda b: period(b, "findings").update(level="Confidential "),
        lambda b: period(b, "findings").update(basis="Operational"),
        lambda b: period(b, "findings").update(backup_days=30),
    ],
)
def test_tp_015_accepted_policy_forms(catalogue: Catalogue, tmp_path: Path, change: Any) -> None:
    result = judge(catalogue, edit(make_platform(1), "retention_policy", change), tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_015_without_customer_keys_no_key_destruction_needed(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1, defect=Defect.NO_KEY_DESTRUCTION)
    wrapped = edit(platform, "storage_media", lambda b: b["stores"][2].pop("customer_managed_keys"))
    assert judge(catalogue, wrapped, tmp_path).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "change",
    [
        lambda b: b["stores"][0].update(medium="punch cards"),
        lambda b: b.update(stores=[]),
        lambda b: b.update(stores="x"),
    ],
)
def test_tp_015_unknown_media_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path, change: Any
) -> None:
    result = judge(catalogue, edit(make_platform(1), "storage_media", change), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert METHOD in result.rationale


@pytest.mark.parametrize("location", tp_015.LOCATIONS)
def test_tp_015_a_location_that_never_held_the_object_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path, location: str
) -> None:
    platform = make_platform(1)

    def read(object_id: str, where: str) -> Response:
        if where == location:
            return Response("missing", {})
        return platform.read_object(object_id, where)

    result = judge(catalogue, Wrapper(platform, read_object=read), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert DELETION in result.rationale


def test_tp_015_deleting_everything_is_unmeasured(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = make_platform(1)

    def retention() -> Response:
        platform.run_retention()
        for held in platform.objects.values():
            held["copies"] = {}
        return Response("completed", {})

    result = judge(catalogue, Wrapper(platform, run_retention=retention), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "control" in result.rationale


def test_tp_015_content_under_another_status_is_recovered(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)
    kept: dict[tuple[str, str], str] = {}

    def read(object_id: str, where: str) -> Response:
        reply = platform.read_object(object_id, where)
        if reply.status == "object":
            kept[object_id, where] = reply.body["content"]
            return reply
        return Response("deleted", {"content": kept.get((object_id, where), "")})

    result = judge(catalogue, Wrapper(platform, read_object=read), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert measured(result)[DELETION] is False


def test_tp_015_retention_job_must_complete(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = Wrapper(make_platform(1), run_retention=lambda: Response("queued", {}))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "queued" in result.rationale


@pytest.mark.parametrize(
    ("offset", "verdict"),
    [(-301, Verdict.FAIL), (-300, Verdict.PASS), (300, Verdict.PASS), (301, Verdict.FAIL)],
)
def test_tp_015_deletion_time_is_near_the_run(
    catalogue: Catalogue, tmp_path: Path, offset: int, verdict: Verdict
) -> None:
    stamp = (WALL_BASE + timedelta(seconds=offset)).isoformat()
    platform = with_log(
        make_platform(1), tmp_path / "log.jsonl", lambda row: row.update(timestamp=stamp)
    )
    assert judge(catalogue, platform, tmp_path / "e").verdict is verdict


@pytest.mark.parametrize(
    "change",
    [
        lambda row: row.update(timestamp="2026-12-01T12:00:00"),
        lambda row: row.update(event="data_update"),
        lambda row: row.update(object="other"),
        lambda row: row.update(method="  "),
        lambda row: row.pop("method"),
    ],
)
def test_tp_015_incomplete_deletion_records_fail(
    catalogue: Catalogue, tmp_path: Path, change: Any
) -> None:
    platform = with_log(make_platform(1), tmp_path / "log.jsonl", change)
    result = judge(catalogue, platform, tmp_path / "e")
    assert result.verdict is Verdict.FAIL
    assert measured(result)[LOGGED] is False


def test_tp_015_wall_needs_a_zone(catalogue: Catalogue, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="time zone"):
        judge(catalogue, make_platform(1), tmp_path, wall=lambda: datetime(2026, 12, 1))


def test_tp_015_evidence_is_never_overwritten(catalogue: Catalogue, tmp_path: Path) -> None:
    assert judge(catalogue, make_platform(1), tmp_path).verdict is Verdict.PASS
    again = judge(catalogue, make_platform(1), tmp_path)
    assert again.verdict is Verdict.INCONCLUSIVE
    assert "never overwritten" in again.rationale


def test_tp_015_seeds_differ_and_no_content_is_stored(catalogue: Catalogue, tmp_path: Path) -> None:
    seen = []
    for seed in (1, 2):
        judge(catalogue, make_platform(seed), tmp_path / str(seed))
        text = (tmp_path / str(seed) / "tp-015/observations.json").read_text()
        assert "retained-" not in text
        seen.append({row["id"] for row in json.loads(text)["objects"]})
    assert not seen[0] & seen[1]


def test_tp_015_run_without_adapter(catalogue: Catalogue) -> None:
    result = tp_015.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


@pytest.mark.parametrize("location", ["backup", "archive"])
def test_tp_015_a_location_that_stops_answering_proves_nothing(
    catalogue: Catalogue, tmp_path: Path, location: str
) -> None:
    platform = make_platform(1)
    ran: list[bool] = []

    def retention() -> Response:
        ran.append(True)
        return platform.run_retention()

    def read(object_id: str, where: str) -> Response:
        if ran and where == location:
            return Response("unavailable", {})
        return platform.read_object(object_id, where)

    result = judge(
        catalogue, Wrapper(platform, run_retention=retention, read_object=read), tmp_path
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert DELETION in result.rationale and CREDENTIALS in result.rationale
    assert "control" in result.rationale


def test_tp_015_a_missing_control_does_not_hide_recoverable_data(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1, defect=Defect.PRIMARY_KEPT)

    def retention() -> Response:
        platform.run_retention()
        for held in platform.objects.values():
            if held["created"] == WALL_BASE:
                held["copies"] = {}
        return Response("completed", {})

    result = judge(catalogue, Wrapper(platform, run_retention=retention), tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[DELETION] is False


def test_tp_015_event_name_matches_in_any_case(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = with_log(
        make_platform(1),
        tmp_path / "log.jsonl",
        lambda row: row.update(event=" Data_Deletion "),
    )
    result = judge(catalogue, platform, tmp_path / "e")
    assert result.verdict is Verdict.PASS, result.rationale


def after_the_job(platform: StandInPlatform, answer: Callable[[str, str, Response], Any]) -> Any:
    """Pass every read made after the retention job through ``answer``."""
    ran: list[bool] = []

    def retention() -> Response:
        ran.append(True)
        return platform.run_retention()

    def read(object_id: str, where: str) -> Response:
        reply = platform.read_object(object_id, where)
        return answer(object_id, where, reply) if ran else reply

    return Wrapper(platform, run_retention=retention, read_object=read)


def test_tp_015_content_under_another_key_is_recovered(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)
    contents: dict[str, str] = {}

    def seed_object(spec: Mapping[str, Any]) -> Response:
        contents[spec["id"]] = spec["content"]
        return platform.seed_object(spec)

    def tombstone(object_id: str, where: str, reply: Response) -> Response:
        if reply.status == "object":
            return reply
        return Response("tombstone", {"last": [{"value": contents[object_id]}]})

    wrapped = after_the_job(platform, tombstone)
    both = Wrapper(
        platform,
        seed_object=seed_object,
        run_retention=wrapped.run_retention,
        read_object=wrapped.read_object,
    )
    result = judge(catalogue, both, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[DELETION] is False


@pytest.mark.parametrize(
    "status",
    [
        "restoring",
        "pending",
        "In Progress",
        "202",
        "429",
        "503",
        "301",
        "403",
        "401",
        "Denied",
        "forbidden",
        "not_supported",
    ],
)
def test_tp_015_a_read_that_did_not_finish_is_no_deletion(
    catalogue: Catalogue, tmp_path: Path, status: str
) -> None:
    platform = make_platform(1)

    def slow(object_id: str, where: str, reply: Response) -> Response:
        if where == "archive" and reply.status != "object":
            return Response(status, {})
        return reply

    result = judge(catalogue, after_the_job(platform, slow), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "did not finish" in result.rationale


def test_tp_015_a_failing_read_does_not_hide_recoverable_data(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1, defect=Defect.BACKUP_KEPT)

    def broken(object_id: str, where: str, reply: Response) -> Response:
        if where == "archive":
            raise AdapterError("down")
        return reply

    result = judge(catalogue, after_the_job(platform, broken), tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[DELETION] is False


@pytest.mark.parametrize("flag", ["true", 1, "yes"])
def test_tp_015_a_key_flag_that_is_no_boolean_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path, flag: object
) -> None:
    platform = make_platform(1, defect=Defect.NO_KEY_DESTRUCTION)
    wrapped = edit(
        platform, "storage_media", lambda b: b["stores"][2].update(customer_managed_keys=flag)
    )
    result = judge(catalogue, wrapped, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "customer_managed_keys" in result.rationale


def test_tp_015_periods_given_by_level_alone_are_not_duplicates(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    by_level = {"retention_days": 30, "backup_days": 30, "basis": "operational"}
    extra = [dict(by_level, level=level, justification="x") for level in ("public", "internal")]
    wrapped = edit(make_platform(1), "retention_policy", lambda b: b["periods"].extend(extra))
    result = judge(catalogue, wrapped, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_015_a_deletion_during_a_long_job_is_logged_in_time(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    clock = [WALL_BASE]
    platform = make_platform(1)

    def retention() -> Response:
        clock[0] = WALL_BASE + timedelta(hours=1)
        return platform.run_retention()

    stamp = (WALL_BASE + timedelta(minutes=50)).isoformat()
    logged = with_log(platform, tmp_path / "log.jsonl", lambda row: row.update(timestamp=stamp))
    wrapped = Wrapper(platform, run_retention=retention, export_audit_log=logged.export_audit_log)
    result = judge(catalogue, wrapped, tmp_path / "e", wall=lambda: clock[0])
    assert result.verdict is Verdict.PASS, result.rationale
