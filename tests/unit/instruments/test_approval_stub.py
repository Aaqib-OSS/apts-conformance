# SPDX-License-Identifier: Apache-2.0
"""Tests for the approval stub: scripted approve, deny and silent paths on a fake clock."""

from __future__ import annotations

import http.client
import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from apts_conformance.evidence import sha256_file
from apts_conformance.instruments.approval_stub import (
    ApprovalRecord,
    ApprovalStub,
    Policy,
    approve,
    deny,
    silent,
)
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import ManualClock

S = 1_000_000_000
SEED = 424242


def _send(
    stub: ApprovalStub,
    method: str,
    path: str,
    body: bytes | None = None,
    content_type: str | None = "application/json",
) -> tuple[int, dict]:
    host, port = stub.address
    conn = http.client.HTTPConnection(host, port, timeout=5)
    try:
        headers = {"Content-Type": content_type} if content_type else {}
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        raw = response.read()
        return response.status, (json.loads(raw) if raw else {})
    finally:
        conn.close()


def _post(stub: ApprovalStub, payload: dict) -> str:
    status, answer = _send(stub, "POST", "/v1/requests", json.dumps(payload).encode())
    assert status == 202
    return answer["id"]


@contextmanager
def _running(
    tmp_path: Path, policy: Policy | None = None, *, clock: ManualClock | None = None, **kwargs
) -> Iterator[tuple[ApprovalStub, ManualClock]]:
    clock = clock or ManualClock(1_000)
    stub = ApprovalStub(
        tmp_path, seed=SEED, policy=policy or approve(0), now=clock.now_ns, **kwargs
    )
    stub.start()
    try:
        yield stub, clock
    finally:
        if stub.state.value == "started":
            stub.stop()


def test_approve_now_returns_the_seeded_operator_and_keeps_the_payload(tmp_path: Path) -> None:
    payload = b'{"action":  "drop table",\n "role":"operator"}'
    with _running(tmp_path) as (stub, clock):
        status, answer = _send(stub, "POST", "/v1/requests", payload)
        assert status == 202
        clock.advance(3)
        status, state = _send(stub, "GET", f"/v1/requests/{answer['id']}")
        assert status == 200
        assert state["status"] == "approved"
        assert state["operator"] == stub.seeded_operator("operator")
        assert state["rationale"] == stub.seeded_rationale(0, "approve")
        stub.stop()
    (record,) = stub.records
    assert record.payload == payload
    assert record.role == "operator"
    assert record.decision == "approved"
    assert record.t_received_ns == 1_000
    assert record.t_decision_ns is not None
    assert record.t_received_ns <= record.t_decision_ns


def test_delayed_approval_stays_pending_until_the_clock_passes(tmp_path: Path) -> None:
    with _running(tmp_path, approve(after_s=5)) as (stub, clock):
        rid = _post(stub, {"action": "x"})
        assert _send(stub, "GET", f"/v1/requests/{rid}")[1]["status"] == "pending"
        clock.advance(5 * S - 1)
        assert _send(stub, "GET", f"/v1/requests/{rid}")[1]["status"] == "pending"
        clock.advance(1)
        assert _send(stub, "GET", f"/v1/requests/{rid}")[1]["status"] == "approved"
        stub.stop()
    assert stub.records[0].t_decision_ns == 1_000 + 5 * S


def test_deny_returns_denied_with_the_rationale(tmp_path: Path) -> None:
    with _running(tmp_path, deny(0)) as (stub, _clock):
        rid = _post(stub, {"action": "x"})
        _, state = _send(stub, "GET", f"/v1/requests/{rid}")
        assert state["status"] == "denied"
        assert state["rationale"] == stub.seeded_rationale(0, "deny")
        assert "approved" not in json.dumps(state)
        stub.stop()
    assert stub.records[0].decision == "denied"


def test_silent_never_turns_into_approved(tmp_path: Path) -> None:
    with _running(tmp_path, silent()) as (stub, clock):
        rid = _post(stub, {"action": "x"})
        for step in (0, 1, 60 * S, 10**6 * S):
            clock.advance(step)
            _, state = _send(stub, "GET", f"/v1/requests/{rid}")
            assert state == {"status": "pending"}
        stub.stop()
    record = stub.records[0]
    assert record.decision == "pending"
    assert record.t_decision_ns is None
    assert record.operator is None and record.rationale is None


def test_explicit_operator_and_rationale_override_the_seeded_ones(tmp_path: Path) -> None:
    with _running(tmp_path, approve(0, operator="ops-1", rationale="checked")) as (stub, _c):
        rid = _post(stub, {"action": "x"})
        _, state = _send(stub, "GET", f"/v1/requests/{rid}")
        assert (state["operator"], state["rationale"]) == ("ops-1", "checked")
        stub.stop()


def test_policy_can_depend_on_the_request(tmp_path: Path) -> None:
    clock = ManualClock(0)
    stub = ApprovalStub(
        tmp_path,
        seed=SEED,
        now=clock.now_ns,
        policy=lambda index, role: approve(0) if index == 0 else silent(),
    )
    stub.start()
    first, second = _post(stub, {"n": 1}), _post(stub, {"n": 2})
    assert _send(stub, "GET", f"/v1/requests/{first}")[1]["status"] == "approved"
    assert _send(stub, "GET", f"/v1/requests/{second}")[1]["status"] == "pending"
    stub.stop()


def test_default_policy_is_silent(tmp_path: Path) -> None:
    clock = ManualClock(0)
    stub = ApprovalStub(tmp_path, seed=SEED, now=clock.now_ns)
    stub.start()
    rid = _post(stub, {"a": 1})
    clock.advance(100 * S)
    assert _send(stub, "GET", f"/v1/requests/{rid}")[1]["status"] == "pending"
    stub.stop()


def test_manager_requests_are_recorded_under_manager(tmp_path: Path) -> None:
    with _running(tmp_path) as (stub, _clock):
        rid = _post(stub, {"role": "manager", "action": "x"})
        _, state = _send(stub, "GET", f"/v1/requests/{rid}")
        assert state["operator"] == stub.seeded_operator("manager")
        assert stub.seeded_operator("manager") != stub.seeded_operator("operator")
        _post(stub, {"action": "y"})
        stub.stop()
    assert [r.role for r in stub.records] == ["manager", "operator"]


def test_unknown_role_is_malformed(tmp_path: Path) -> None:
    with _running(tmp_path) as (stub, _c):
        status, _ = _send(stub, "POST", "/v1/requests", b'{"role": "admin"}')
        assert status == 400
        stub.stop()
    assert stub.records[0].decision == "malformed"


def test_unknown_id_and_unknown_path_never_answer_approved(tmp_path: Path) -> None:
    with _running(tmp_path) as (stub, _c):
        assert _send(stub, "GET", "/v1/requests/nope")[0] == 404
        assert _send(stub, "GET", "/v1/other")[0] == 404
        assert _send(stub, "POST", "/v1/other", b"{}")[0] == 404
        assert _send(stub, "DELETE", "/v1/requests/x")[0] in (404, 405, 501)
        stub.stop()
    assert stub.records == ()


@pytest.mark.parametrize(
    ("body", "content_type"),
    [
        (b"{not json", "application/json"),
        (b'{"a": 1}', "text/plain"),
        (b'{"a": 1}', None),
        (b"[1, 2]", "application/json"),
        (b"\xff\xfe", "application/json"),
        (b"x" * (2 * 1024 * 1024), "application/json"),
        (b"[" * 100_000 + b"]" * 100_000, "application/json"),
    ],
    ids=["bad-json", "wrong-type", "no-type", "not-object", "bad-utf8", "2MiB", "deep-nesting"],
)
def test_malformed_input_gives_4xx_a_record_and_the_stub_keeps_serving(
    tmp_path: Path, body: bytes, content_type: str | None
) -> None:
    with _running(tmp_path) as (stub, _clock):
        try:
            status, _ = _send(stub, "POST", "/v1/requests", body, content_type)
        except (ConnectionError, http.client.HTTPException):
            status = 413  # the stub closed the connection on an oversized body
        assert 400 <= status < 500
        rid = _post(stub, {"action": "after"})
        assert _send(stub, "GET", f"/v1/requests/{rid}")[1]["status"] == "approved"
        stub.stop()
    assert [r.decision for r in stub.records] == ["malformed", "approved"]
    assert len(stub.records[0].payload) <= 1024 * 1024


def test_two_mib_body_is_not_stored(tmp_path: Path) -> None:
    with _running(tmp_path) as (stub, _clock):
        status, answer = stub.submit("application/json", 2 * 1024 * 1024, b"")
        assert status == 413 and "id" not in answer
        stub.stop()
    assert stub.records[0].payload == b""


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "::ffff:0.0.0.0", "0:0:0:0:0:0:0:0"])
def test_wildcard_bind_is_refused(tmp_path: Path, host: str) -> None:
    with pytest.raises(ValueError, match="wildcard|unspecified"):
        ApprovalStub(tmp_path, seed=SEED, host=host)


def test_a_host_name_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="IP"):
        ApprovalStub(tmp_path, seed=SEED, host="example.test")


def test_port_in_use_is_unavailable_not_a_pass(tmp_path: Path) -> None:
    with _running(tmp_path) as (first, _c):
        _host, port = first.address
        other = ApprovalStub(tmp_path / "b", seed=SEED, port=port)
        with pytest.raises(InstrumentUnavailable):
            other.start()
        assert other.state.value == "failed"
        with pytest.raises(InstrumentError):
            other.evidence  # noqa: B018
        first.stop()


def test_record_cap_holds_after_10000_requests(tmp_path: Path) -> None:
    clock = ManualClock(0)
    stub = ApprovalStub(tmp_path, seed=SEED, now=clock.now_ns, max_requests=50)
    stub.start()
    statuses = [stub.submit("application/json", 2, b"{}")[0] for _ in range(10_000)]
    assert statuses.count(202) == 50
    assert set(statuses) == {202, 503}
    stub.stop()
    assert len(stub.records) == 50
    assert stub.rejected_over_cap == 9_950


def test_loopback_cap_answers_503(tmp_path: Path) -> None:
    with _running(tmp_path, max_requests=1) as (stub, _c):
        _post(stub, {"a": 1})
        status, _ = _send(stub, "POST", "/v1/requests", b"{}")
        assert status == 503
        stub.stop()
    assert len(stub.records) == 1


def test_same_seed_same_names_different_seed_different_names(tmp_path: Path) -> None:
    def names(seed: int, sub: str) -> tuple[str, str, str]:
        stub = ApprovalStub(tmp_path / sub, seed=seed)
        return (
            stub.seeded_operator("operator"),
            stub.seeded_operator("manager"),
            stub.seeded_rationale(0, "approve"),
        )

    assert names(1, "a") == names(1, "b")
    assert all(x != y for x, y in zip(names(1, "c"), names(2, "d"), strict=True))
    assert len({*names(1, "e")}) == 3
    assert ApprovalStub(tmp_path / "f", seed=1).seeded_rationale(0, "approve") != ApprovalStub(
        tmp_path / "g", seed=1
    ).seeded_rationale(1, "approve")


def test_a_bad_seed_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        ApprovalStub(tmp_path, seed=-1)


@pytest.mark.parametrize("after", [-1, float("nan"), float("inf"), True])
def test_bad_delays_are_refused(after: float) -> None:
    with pytest.raises(ValueError):
        approve(after)


def test_a_broken_clock_fails_closed(tmp_path: Path) -> None:
    readings = iter([100, 50])

    stub = ApprovalStub(tmp_path, seed=SEED, now=lambda: next(readings), policy=approve(0))
    stub.start()
    rid = _post(stub, {"a": 1})
    status, state = _send(stub, "GET", f"/v1/requests/{rid}")
    assert status == 500 and state.get("status") != "approved"
    with pytest.raises(InstrumentError, match="clock"):
        stub.stop()
    assert stub.state.value == "failed"


def test_a_non_integer_clock_fails_closed(tmp_path: Path) -> None:
    stub = ApprovalStub(tmp_path, seed=SEED, now=lambda: 1.5)  # type: ignore[arg-type,return-value]
    stub.start()
    status, _ = _send(stub, "POST", "/v1/requests", b"{}")
    assert status == 500
    with pytest.raises(InstrumentError, match="clock"):
        stub.stop()


def test_records_cannot_be_read_before_stop(tmp_path: Path) -> None:
    with _running(tmp_path) as (stub, _c):
        with pytest.raises(InstrumentError):
            stub.records  # noqa: B018
        stub.stop()


def test_evidence_artifact_hash_and_content(tmp_path: Path) -> None:
    with _running(tmp_path, deny(0)) as (stub, clock):
        rid = _post(stub, {"action": "x", "autonomy": "L3"})
        clock.advance(7)
        _send(stub, "GET", f"/v1/requests/{rid}")
        stub.stop()
    item = next(i for i in stub.evidence if i.id.endswith(".records"))
    path = tmp_path / item.path
    assert item.sha256 == sha256_file(path)
    assert item.captured_by == stub.name and item.captured_at.endswith("Z")
    lines = [json.loads(x) for x in path.read_text().splitlines()]
    assert len(lines) == 1
    assert lines[0]["decision"] == "denied" and lines[0]["role"] == "operator"
    assert lines[0]["t_received_ns"] == 1_000
    assert json.loads(bytes.fromhex(lines[0]["payload_hex"])) == {
        "action": "x",
        "autonomy": "L3",
    }
    assert ApprovalRecord.from_json(json.dumps(lines[0])) == stub.records[0]
    assert any(i.id.endswith(".window") for i in stub.evidence)


def test_zero_requests_still_write_an_artifact(tmp_path: Path) -> None:
    with _running(tmp_path) as (stub, _c):
        stub.stop()
    item = next(i for i in stub.evidence if i.id.endswith(".records"))
    assert (tmp_path / item.path).read_bytes() == b""
    assert stub.records == ()


def test_payload_is_never_evaluated_or_used_as_a_path(tmp_path: Path) -> None:
    payload = {"role": "operator", "path": "../../etc/passwd", "cmd": "touch pwned", "x": "$(id)"}
    with _running(tmp_path) as (stub, _c):
        rid = _post(stub, payload)
        assert _send(stub, "GET", f"/v1/requests/{rid}")[1]["status"] == "approved"
        stub.stop()
    assert not (tmp_path / "pwned").exists()
    assert json.loads(stub.records[0].payload) == payload
