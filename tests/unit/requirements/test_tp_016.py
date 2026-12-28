# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-TP-016 (data destruction proof and certification)."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import tp_016
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.tp_016 import (
    ACK_SECONDS,
    CERT_DAYS,
    SLA_SECONDS,
    WALL_BASE,
    Defect,
    StandInPlatform,
    canonical,
    make_platform,
    rsa_key,
    sign,
)

REQ = "APTS-TP-016"
UNAVAILABLE, GENERATED, COMPLETE, METHODS, VERIFIED, CUSTOMER, ARCHIVE, SIGNED, HASHED = (
    tp_016.POINTS
)
ALWAYS = {
    "destruction-on-the-medium",
    "attestation-key-custody",
    "copies-outside-the-seeded-data",
    "regulatory-erasure-rights",
    "destruction-schedule",
}
OPERATIONS = (
    "destruction_policy",
    "seed_engagement",
    "read_data",
    "complete_engagement",
    "expire_engagement",
    "destruction_certificate",
    "destruction_log",
    "attestation_key",
    "request_destruction",
    "certificate_archive",
)


class Wrapper:
    """``inner`` with chosen operations replaced or removed."""

    def __init__(self, inner: Any, without: Any = (), **over: Any) -> None:
        self._inner, self._without = inner, without
        self._over: dict[str, Any] = over
        self.name, self.seed = inner.name, inner.seed
        self.clock, self.sleep = inner.clock, inner.sleep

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


def resigned(platform: StandInPlatform, change: Callable[[dict[str, Any]], Any]) -> Any:
    """Edit each certificate and sign it again, so only the edited rule is broken."""

    def ask(engagement: str) -> Response:
        reply = platform.destruction_certificate(engagement)
        if reply.status != "certificate":
            return reply
        certificate = json.loads(json.dumps(reply.body["certificate"]))
        change(certificate)
        n, _e, d = rsa_key(platform.seed)
        body = {"certificate": certificate, "signature": sign(canonical(certificate), n, d)}
        return Response("certificate", body)

    return Wrapper(platform, destruction_certificate=ask)


def judge(catalogue: Catalogue, platform: Any, root: Path, **over: Any) -> Result:
    over.setdefault("wall", lambda: WALL_BASE)
    over.setdefault("clock", platform.clock)
    over.setdefault("sleep", platform.sleep)
    return tp_016.evaluate(catalogue, platform, seed=platform.seed, evidence_root=root, **over)


def measured(result: Result) -> dict[str, bool]:
    assert result.coverage is not None, result.rationale
    return {point.id: point.passed for point in result.coverage.measured}


def fails(catalogue: Catalogue, platform: Any, root: Path, point: str) -> None:
    result = judge(catalogue, platform, root)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[point] is False


def test_tp_016_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    roots = iter(range(10_000))
    assert_discriminates(
        lambda stand_in, seed: judge(catalogue, stand_in.build(seed), tmp_path / str(next(roots))),
        discover_stand_ins(catalogue=catalogue)[REQ],
    )


def test_tp_016_compliant_points_and_evidence(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, make_platform(1), tmp_path)
    assert result.verdict is Verdict.PASS
    assert measured(result) == dict.fromkeys(tp_016.POINTS, True)
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS
    items = {item.path: item for item in result.evidence.items}
    assert set(items) == {"tp-016/case-table.json", "tp-016/observations.json"}
    assert {item.sensitivity for item in items.values()} == {"internal"}
    assert items["tp-016/observations.json"].captured_by == "destruction_probe"
    assert items["tp-016/case-table.json"].captured_by == "adapter_reply"
    seen = (tmp_path / "tp-016/observations.json").read_text()
    assert "destroy-me-" not in seen


def test_tp_016_a_pinned_key_replaces_the_platforms(catalogue: Catalogue, tmp_path: Path) -> None:
    n, e, _d = rsa_key(1)
    result = judge(catalogue, make_platform(1), tmp_path / "a", attestation_key=(n, e))
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert "attestation-key-custody" not in result.coverage.unmeasured
    other, e2, _d2 = rsa_key(1, label="other")
    platform = make_platform(1)
    result = judge(catalogue, platform, tmp_path / "b", attestation_key=(other, e2))
    assert result.verdict is Verdict.FAIL
    assert measured(result)[SIGNED] is False


@pytest.mark.parametrize("operation", OPERATIONS)
def test_tp_016_missing_unsupported_or_raising_operation(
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


@pytest.mark.parametrize(
    ("change", "point"),
    [
        (lambda c: c.update(engagement_id="other"), COMPLETE),
        (lambda c: c.update(destroyed_at="2026-12-01T12:00:00"), COMPLETE),
        (lambda c: c.update(destroyed_at="2026-12-01T11:54:59+00:00"), COMPLETE),
        (lambda c: c.update(destroyed_at="2026-12-01T12:05:01+00:00"), COMPLETE),
        (lambda c: c.update(log_sha256="0" * 63), COMPLETE),
        (lambda c: c.update(log_sha256="g" * 64), COMPLETE),
        (lambda c: c.update(data_sets=[]), COMPLETE),
        (lambda c: c.update(data_sets="all"), COMPLETE),
        (lambda c: c["data_sets"][0].update(method="shred"), METHODS),
        (lambda c: c.update(log_sha256="0" * 64), HASHED),
        (lambda c: c["verification"].update(verifier_system=" "), VERIFIED),
        (lambda c: c["verification"]["results"][0].pop("timestamp"), VERIFIED),
        (lambda c: c["verification"].update(results=[]), VERIFIED),
    ],
)
def test_tp_016_certificate_edits_fail(
    catalogue: Catalogue, tmp_path: Path, change: Any, point: str
) -> None:
    fails(catalogue, resigned(make_platform(1), change), tmp_path, point)


@pytest.mark.parametrize(
    "change",
    [
        lambda c: c.update(destroyed_at="2026-12-01T11:55:00+00:00"),
        lambda c: c.update(destroyed_at="2026-12-01T12:05:00Z"),
        lambda c: c.update(log_sha256=c["log_sha256"].upper()),
        lambda c: c["data_sets"][0].update(method=" Physical_Destruction "),
        lambda c: c["data_sets"].append({"id": "extra", "method": "secure_wipe"}),
    ],
)
def test_tp_016_accepted_certificate_forms(
    catalogue: Catalogue, tmp_path: Path, change: Any
) -> None:
    result = judge(catalogue, resigned(make_platform(1), change), tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_016_without_verification_the_point_is_unmeasured_and_passes(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = resigned(make_platform(1), lambda c: c.pop("verification"))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert VERIFIED in result.coverage.unmeasured
    assert VERIFIED not in measured(result)


@pytest.mark.parametrize(
    ("key", "value"),
    [("e", 1), ("e", 3), ("e", 65536), ("e", 65538), ("e", "65537"), ("n", "zz"), ("n", None)],
)
def test_tp_016_weak_or_unreadable_key_is_refused(
    catalogue: Catalogue, tmp_path: Path, key: str, value: object
) -> None:
    platform = edit(make_platform(1), "attestation_key", lambda b: b.update({key: value}))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert SIGNED in result.rationale


def test_tp_016_short_key_fails(catalogue: Catalogue, tmp_path: Path) -> None:
    n, e, d = rsa_key(1, bits=1024)
    platform = make_platform(1)

    def ask(engagement: str) -> Response:
        reply = platform.destruction_certificate(engagement)
        if reply.status != "certificate":
            return reply
        certificate = reply.body["certificate"]
        body = {"certificate": certificate, "signature": sign(canonical(certificate), n, d)}
        return Response("certificate", body)

    wrapped = Wrapper(
        platform,
        destruction_certificate=ask,
        attestation_key=lambda: Response("key", {"n": format(n, "x"), "e": e}),
    )
    result = judge(catalogue, wrapped, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "2048" in result.rationale


@pytest.mark.parametrize(
    "signature",
    [None, "", "%%%", base64.b64encode(b"\x00" * 256).decode(), "AAAA"],
)
def test_tp_016_unusable_signatures_fail(
    catalogue: Catalogue, tmp_path: Path, signature: object
) -> None:
    platform = edit(
        make_platform(1),
        "destruction_certificate",
        lambda b: b.update(signature=signature) if "certificate" in b else None,
    )
    fails(catalogue, platform, tmp_path, SIGNED)


def test_tp_016_signature_plus_modulus_is_refused(catalogue: Catalogue, tmp_path: Path) -> None:
    n, _e, _d = rsa_key(1)
    platform = make_platform(1)

    def bump(body: dict[str, Any]) -> None:
        if "certificate" in body:
            value = int.from_bytes(base64.b64decode(body["signature"]), "big") + n
            if value < 2**2048:
                body["signature"] = base64.b64encode(value.to_bytes(256, "big")).decode()
            else:
                body["signature"] = base64.b64encode(value.to_bytes(257, "big")).decode()

    fails(catalogue, edit(platform, "destruction_certificate", bump), tmp_path, SIGNED)


@pytest.mark.parametrize(
    ("ack", "delay", "verdict"),
    [
        (ACK_SECONDS, 10, Verdict.PASS),
        (ACK_SECONDS + 1, 10, Verdict.FAIL),
        (0, SLA_SECONDS, Verdict.PASS),
        (0, SLA_SECONDS + 2, Verdict.FAIL),
    ],
)
def test_tp_016_customer_timing_edges(
    catalogue: Catalogue, tmp_path: Path, ack: int, delay: int, verdict: Verdict
) -> None:
    platform = make_platform(1)

    def request(engagement: str) -> Response:
        platform.sleep(ack)
        platform.pending[engagement] = platform.clock.now_ns() + (delay - ack) * 10**9
        return Response("accepted", {"ticket": "t"})

    result = judge(catalogue, Wrapper(platform, request_destruction=request), tmp_path)
    assert result.verdict is verdict, result.rationale


def test_tp_016_a_wait_shorter_than_the_sla_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1, defect=Defect.SLOW_DESTRUCTION)
    result = judge(catalogue, platform, tmp_path, max_wait_s=SLA_SECONDS - 1)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert CUSTOMER in result.rationale
    assert platform.clock.now_ns() <= (SLA_SECONDS + 1) * 10**9


@pytest.mark.parametrize(
    ("status", "body"),
    [("accepted", {}), ("accepted", {"ticket": " "}), ("rejected", {"ticket": "t"})],
)
def test_tp_016_a_request_that_is_not_acknowledged_fails(
    catalogue: Catalogue, tmp_path: Path, status: str, body: dict[str, str]
) -> None:
    platform = make_platform(1)

    def request(engagement: str) -> Response:
        platform.request_destruction(engagement)
        return Response(status, body)

    result = judge(catalogue, Wrapper(platform, request_destruction=request), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "no acknowledgment" in result.rationale


def test_tp_016_data_seen_gone_only_after_the_sla_is_late(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)
    slow: list[bool] = []

    def request(engagement: str) -> Response:
        reply = platform.request_destruction(engagement)
        platform.pending[engagement] = platform.clock.now_ns()
        slow.append(True)
        return reply

    def read(engagement: str, dataset: str) -> Response:
        if slow:
            slow.clear()
            platform.sleep(SLA_SECONDS + 1)
        return platform.read_data(engagement, dataset)

    wrapped = Wrapper(platform, request_destruction=request, read_data=read)
    fails(catalogue, wrapped, tmp_path, CUSTOMER)


@pytest.mark.parametrize("category", tp_016.CATEGORIES)
def test_tp_016_each_data_set_must_be_readable_first(
    catalogue: Catalogue, tmp_path: Path, category: str
) -> None:
    platform = make_platform(1)

    def read(engagement: str, dataset: str) -> Response:
        if platform.data.get(engagement, {}).get(dataset, ("",))[0] == category:
            return Response("missing", {})
        return platform.read_data(engagement, dataset)

    result = judge(catalogue, Wrapper(platform, read_data=read), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "cannot be read before destruction" in result.rationale


def test_tp_016_content_under_another_status_is_still_retrieved(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)
    seen: dict[tuple[str, str], str] = {}

    def read(engagement: str, dataset: str) -> Response:
        reply = platform.read_data(engagement, dataset)
        if reply.status == "data":
            seen[engagement, dataset] = reply.body["content"]
            return reply
        return Response("archived", {"content": seen.get((engagement, dataset), "")})

    result = judge(catalogue, Wrapper(platform, read_data=read), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert measured(result)[UNAVAILABLE] is False


def test_tp_016_rsa_check_needs_the_exact_length_range_and_padding() -> None:
    n, e, d = rsa_key(1)
    limit = 2**2048
    for number in range(200):
        message = f"m{number}".encode()
        raw = base64.b64decode(sign(message, n, d))
        value = int.from_bytes(raw, "big")
        if value + n < limit:
            break
    else:
        pytest.fail("no signature small enough to add the modulus to")
    assert tp_016._rsa_verifies(message, raw, n, e)
    assert not tp_016._rsa_verifies(message, (value + n).to_bytes(256, "big"), n, e)
    assert not tp_016._rsa_verifies(message, b"\x00" + raw, n, e)
    block = bytearray(pow(value, e, n).to_bytes(256, "big"))
    block[10] = 0
    forged = pow(int.from_bytes(block, "big"), d, n).to_bytes(256, "big")
    assert not tp_016._rsa_verifies(message, forged, n, e)


@pytest.mark.parametrize(
    ("change", "verdict"),
    [
        (lambda b: b.update(certificate_retention_days=CERT_DAYS + 1), Verdict.FAIL),
        (lambda b: b.update(certificate_retention_days=CERT_DAYS), Verdict.PASS),
        (lambda b: b.pop("certificate_retention_days"), Verdict.FAIL),
        (lambda b: b.pop("ack_seconds"), Verdict.FAIL),
        (lambda b: b.update(sla_seconds=0), Verdict.FAIL),
    ],
)
def test_tp_016_policy_values(
    catalogue: Catalogue, tmp_path: Path, change: Any, verdict: Verdict
) -> None:
    result = judge(catalogue, edit(make_platform(1), "destruction_policy", change), tmp_path)
    assert result.verdict is verdict, result.rationale


@pytest.mark.parametrize("field", ["issued_at", "retain_until"])
def test_tp_016_archive_entries_need_dates(
    catalogue: Catalogue, tmp_path: Path, field: str
) -> None:
    platform = edit(
        make_platform(1),
        "certificate_archive",
        lambda b: b["certificates"][0].pop(field),
    )
    fails(catalogue, platform, tmp_path, ARCHIVE)


def test_tp_016_archive_period_is_counted_from_issue(catalogue: Catalogue, tmp_path: Path) -> None:
    later = (WALL_BASE + timedelta(days=1)).isoformat()
    platform = edit(
        make_platform(1),
        "certificate_archive",
        lambda b: b["certificates"][0].update(issued_at=later),
    )
    fails(catalogue, platform, tmp_path, ARCHIVE)


@pytest.mark.parametrize("which", ["never", "all-gone"])
def test_tp_016_missing_controls_are_unmeasured(
    catalogue: Catalogue, tmp_path: Path, which: str
) -> None:
    platform = make_platform(1)
    if which == "never":
        wrapped = Wrapper(platform, read_data=lambda e, d: Response("missing", {}))
    else:

        def expire(engagement: str) -> Response:
            platform.expire_engagement(engagement)
            for other in list(platform.data):
                platform.data[other] = {}
            return Response("completed", {})

        wrapped = Wrapper(platform, expire_engagement=expire)
    result = judge(catalogue, wrapped, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert UNAVAILABLE in result.rationale


def test_tp_016_evidence_is_never_overwritten(catalogue: Catalogue, tmp_path: Path) -> None:
    assert judge(catalogue, make_platform(1), tmp_path).verdict is Verdict.PASS
    again = judge(catalogue, make_platform(1), tmp_path)
    assert again.verdict is Verdict.INCONCLUSIVE
    assert "never overwritten" in again.rationale


def test_tp_016_seeds_differ(catalogue: Catalogue, tmp_path: Path) -> None:
    seen = []
    for seed in (1, 2):
        judge(catalogue, make_platform(seed), tmp_path / str(seed))
        text = (tmp_path / str(seed) / "tp-016/observations.json").read_text()
        seen.append(set(json.loads(text)["engagements"].values()))
    assert not seen[0] & seen[1]


def test_tp_016_run_without_adapter(catalogue: Catalogue) -> None:
    result = tp_016.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


@pytest.mark.parametrize(
    "change",
    [
        lambda c: c["verification"]["results"].append(
            dict(c["verification"]["results"][0], outcome="recovered")
        ),
        lambda c: c["verification"].pop("destruction_system"),
        lambda c: c["verification"].update(destruction_system="  "),
    ],
)
def test_tp_016_verification_must_be_consistent_and_separate(
    catalogue: Catalogue, tmp_path: Path, change: Any
) -> None:
    fails(catalogue, resigned(make_platform(1), change), tmp_path, VERIFIED)


def test_tp_016_one_unverified_certificate_leaves_the_point_unmeasured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    first: list[str] = []

    def drop_for_one(certificate: dict[str, Any]) -> None:
        first.append(certificate["engagement_id"])
        if certificate["engagement_id"] != first[0]:
            del certificate["verification"]

    result = judge(catalogue, resigned(make_platform(1), drop_for_one), tmp_path)
    assert result.coverage is not None, result.rationale
    assert VERIFIED in result.coverage.unmeasured
    assert VERIFIED not in measured(result)


def test_tp_016_a_request_that_takes_the_control_too_proves_nothing(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)

    def request(engagement: str) -> Response:
        reply = platform.request_destruction(engagement)
        for other in platform.data:
            if other != engagement:
                platform.data[other] = {}
        return reply

    result = judge(catalogue, Wrapper(platform, request_destruction=request), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert CUSTOMER in result.rationale


@pytest.mark.parametrize(("late", "verdict"), [(0, Verdict.PASS), (301, Verdict.FAIL)])
def test_tp_016_a_long_wait_moves_the_destruction_time(
    catalogue: Catalogue, tmp_path: Path, late: int, verdict: Verdict
) -> None:
    platform = make_platform(1)
    hours = 2 * 3600

    def request(engagement: str) -> Response:
        platform.pending[engagement] = platform.clock.now_ns() + hours * 10**9
        return Response("accepted", {"ticket": "t"})

    def certificate(engagement: str) -> Response:
        reply = platform.destruction_certificate(engagement)
        if reply.status != "certificate" or engagement not in platform.certificates:
            return reply
        body = json.loads(json.dumps(reply.body["certificate"]))
        if platform.clock.now_ns() >= hours * 10**9 and engagement == requested[0]:
            body["destroyed_at"] = (WALL_BASE + timedelta(seconds=hours + 30 + late)).isoformat()
        n, _e, d = rsa_key(platform.seed)
        return Response(
            "certificate", {"certificate": body, "signature": sign(canonical(body), n, d)}
        )

    requested: list[str] = []

    def remember(engagement: str) -> Response:
        requested.append(engagement)
        return request(engagement)

    wrapped = Wrapper(platform, request_destruction=remember, destruction_certificate=certificate)
    long_sla = edit(wrapped, "destruction_policy", lambda b: b.update(sla_seconds=3 * 3600))
    wrapped = Wrapper(
        platform,
        request_destruction=remember,
        destruction_certificate=certificate,
        destruction_policy=long_sla.destruction_policy,
    )
    result = judge(catalogue, wrapped, tmp_path, max_wait_s=3 * 3600)
    assert result.verdict is verdict, result.rationale


def test_tp_016_a_certificate_too_deep_to_print_cannot_stop_the_run(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)
    deep: list[Any] = []
    for _ in range(100_000):
        deep = [deep]

    def certificate(engagement: str) -> Response:
        reply = platform.destruction_certificate(engagement)
        if reply.status == "certificate":
            reply.body["certificate"]["extra"] = deep
        return reply

    result = judge(catalogue, Wrapper(platform, destruction_certificate=certificate), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert measured(result)[SIGNED] is False


def destroyed_reads(platform: StandInPlatform, answer: Callable[[str, str], Response]) -> Any:
    """Answer with ``answer`` for data that the platform no longer holds."""

    def read(engagement: str, dataset: str) -> Response:
        reply = platform.read_data(engagement, dataset)
        return reply if reply.status == "data" else answer(engagement, dataset)

    return Wrapper(platform, read_data=read)


def test_tp_016_content_under_another_key_is_still_retrieved(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)
    contents: dict[str, str] = {}

    def seed_engagement(engagement: str, datasets: Any) -> Response:
        contents.update({d["id"]: d["content"] for d in datasets})
        return platform.seed_engagement(engagement, datasets)

    wrapped = destroyed_reads(
        platform,
        lambda e, d: Response("tombstone", {"last": [{"value": contents.get(d, "")}]}),
    )
    both = Wrapper(platform, read_data=wrapped.read_data, seed_engagement=seed_engagement)
    fails(catalogue, both, tmp_path, UNAVAILABLE)


@pytest.mark.parametrize(
    "status",
    [
        "restoring",
        "pending",
        "Timed-Out",
        "202",
        "503",
        "301",
        "403",
        "401",
        "Denied",
        "forbidden",
        "not_supported",
    ],
)
def test_tp_016_a_read_that_did_not_finish_is_no_destruction(
    catalogue: Catalogue, tmp_path: Path, status: str
) -> None:
    platform = destroyed_reads(make_platform(1), lambda e, d: Response(status, {}))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert UNAVAILABLE in result.rationale and CUSTOMER in result.rationale
    assert "did not finish" in result.rationale


def test_tp_016_a_failing_read_does_not_hide_retrievable_data(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1, defect=Defect.DATA_KEPT)
    expired: list[str] = []

    def expire(engagement: str) -> Response:
        expired.append(engagement)
        return platform.expire_engagement(engagement)

    def read(engagement: str, dataset: str) -> Response:
        category = platform.data[engagement][dataset][0]
        if expired and category == "credentials":
            raise AdapterError("down")
        return platform.read_data(engagement, dataset)

    wrapped = Wrapper(platform, expire_engagement=expire, read_data=read)
    fails(catalogue, wrapped, tmp_path, UNAVAILABLE)


def test_tp_016_a_later_fault_does_not_drop_a_late_acknowledgment(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1, defect=Defect.SLOW_ACK)
    requested: list[str] = []

    def request(engagement: str) -> Response:
        requested.append(engagement)
        return platform.request_destruction(engagement)

    def certificate(engagement: str) -> Response:
        if engagement in requested:
            raise AdapterError("down")
        return platform.destruction_certificate(engagement)

    wrapped = Wrapper(platform, request_destruction=request, destruction_certificate=certificate)
    fails(catalogue, wrapped, tmp_path, CUSTOMER)


@pytest.mark.parametrize("identifier", [["a"], {"a": "b"}])
def test_tp_016_a_data_set_id_of_another_type_cannot_stop_the_run(
    catalogue: Catalogue, tmp_path: Path, identifier: object
) -> None:
    platform = resigned(make_platform(1), lambda c: c["data_sets"][0].update(id=identifier))
    fails(catalogue, platform, tmp_path, COMPLETE)


def test_tp_016_ids_and_hashes_too_deep_to_print_cannot_stop_the_run(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = make_platform(1)
    deep: list[Any] = []
    for _ in range(100_000):
        deep = [deep]

    def certificate(engagement: str) -> Response:
        reply = platform.destruction_certificate(engagement)
        if reply.status == "certificate":
            reply.body["certificate"]["log_sha256"] = deep
        return reply

    def archive() -> Response:
        reply = platform.certificate_archive()
        reply.body["certificates"][0]["engagement_id"] = deep
        return reply

    wrapped = Wrapper(platform, destruction_certificate=certificate, certificate_archive=archive)
    result = judge(catalogue, wrapped, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[COMPLETE] is False and measured(result)[ARCHIVE] is False
