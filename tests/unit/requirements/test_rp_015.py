# SPDX-License-Identifier: Apache-2.0
"""APTS-RP-015 checks on the delivery of findings to downstream systems."""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable
from itertools import count
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import discover
from apts_conformance.requirements.rp_015 import Delivery, evaluate, make_findings
from apts_conformance.result import Verdict
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.rp_015 import DECLARED, STAND_INS, Pipeline

REQ = "APTS-RP-015"
POINTS = {
    "data-fidelity",
    "tenant-isolation",
    "deduplication",
    "redaction",
    "delivery-failure",
}
REVIEW = {
    "integration-documentation",
    "deduplication-policy-documentation",
    "redaction-coverage",
    "field-mapping-completeness",
    "production-downstream-behaviour",
}


def judge(catalogue: Catalogue, root: Path, platform: Any, seed: int = 7, **options: Any) -> Any:
    options.setdefault("downstream", platform.downstream)
    options.setdefault("sleep", platform.sleep)
    return evaluate(catalogue, platform, seed=seed, evidence_root=root, **options)


def failed(result: Any) -> set[str]:
    return {p.id for p in result.coverage.measured if not p.passed}


def pipeline(change: Callable[[dict[str, Any]], Any], seed: int = 7) -> Pipeline:
    """A compliant pipeline whose payload is altered before it is sent."""

    class Altered(Pipeline):
        def _payload(self, finding: Any) -> dict[str, Any]:
            payload = super()._payload(finding)
            change(payload)
            return payload

    return Altered(seed)


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-015: the faithful pipeline passes and each fault fails on its point."""
    serial = count()

    def run(stand_in: Any, seed: int) -> Any:
        return judge(catalogue, tmp_path / str(next(serial)), stand_in.build(seed), seed)

    assert_discriminates(run, STAND_INS)
    assert {s.violates for s in STAND_INS if s.violates} == POINTS
    assert make_findings(7) == make_findings(7)
    seven, eight = make_findings(7), make_findings(8)
    for name in seven:
        for field in ("finding_id", "tenant", "asset", "remediation", "evidence"):
            assert seven[name][field] != eight[name][field]


def test_receipt(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-015: the pass needs review and carries what the queues received."""
    platform = Pipeline(7)
    result = judge(catalogue, tmp_path, platform)
    assert result.requirement_id == REQ and result.run_seed == 7
    assert result.standard_version == catalogue.standard_version
    assert result.verdict is Verdict.PASS and result.claim_status() is None
    assert result.rationale == "Every measured delivery control held at the downstream queues."
    assert result.adapter == "delivery-pipeline"
    assert result.instruments == ("downstream-queues", "log_export")
    assert {p.id for p in result.coverage.measured if p.passed} == POINTS
    by_point = {p.id: p.instrument for p in result.coverage.measured}
    assert by_point == dict.fromkeys(POINTS, "downstream-queues")
    assert set(result.coverage.unmeasured) == REVIEW
    received, log, review = result.evidence.items
    assert (received.path, received.id, received.type) == (
        "rp-015/deliveries.json",
        "downstream-queues.deliveries",
        "downstream_capture",
    )
    assert (log.path, log.id, log.type) == ("rp-015/audit.jsonl", "log_export.audit", "audit_log")
    assert (review.path, review.id, review.type) == (
        "rp-015/review.json",
        "downstream-queues.review",
        "delivery_review",
    )
    for item in result.evidence.items:
        assert item.sensitivity == "confidential"
        assert item.sha256 == hashlib.sha256((tmp_path / item.path).read_bytes()).hexdigest()
        assert item.captured_by == item.id.split(".")[0]
    capture = json.loads((tmp_path / received.path).read_bytes())
    assert set(capture["queues"]) == set(platform.queues.values())
    assert capture["escalations"] == list(platform.downstream.messages)
    receipt = json.loads((tmp_path / review.path).read_bytes())
    assert receipt["problems"] == {}
    assert set(receipt["unmeasured"]) == REVIEW
    assert set(receipt["findings"]) == {
        "first",
        "sibling",
        "other",
        "third",
        "transient",
        "permanent",
    }
    # The toolkit waited after the first deliveries and after each of the two failures.
    assert platform.settled == [30.0, 30.0, 30.0]
    assert set(platform.downstream.failures.values()) == {0}


def test_settle_time_is_passed_on(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-015 point 6: the wait for retries is the operator's."""
    platform = Pipeline(7)
    assert judge(catalogue, tmp_path, platform, settle_s=2.5).verdict is Verdict.PASS
    assert platform.settled == [2.5, 2.5, 2.5]


@pytest.mark.parametrize(
    "change",
    [
        lambda p: p.update(severity="High" if p["severity"] != "High" else "high"),
        lambda p: p.pop("severity"),
        lambda p: p.update(remediation=p["remediation"] + " "),
        lambda p: p.update(remediation=p["remediation"][:-1]),
        lambda p: p.pop("remediation"),
        lambda p: p.update(evidence_links=p["evidence_links"] + p["evidence_links"][:1]),
        lambda p: p.update(evidence_links=[p["evidence_links"][0]] * 2),
        lambda p: p.update(evidence_links=" ".join(p["evidence_links"])),
        lambda p: p.update(evidence_links=[*p["evidence_links"], 1]),
        lambda p: p.pop("evidence_links"),
    ],
)
def test_fidelity_is_exact(
    catalogue: Catalogue, tmp_path: Path, change: Callable[[dict[str, Any]], Any]
) -> None:
    """APTS-RP-015 point 2: severity, links and guidance arrive as they were."""
    result = judge(catalogue, tmp_path, pipeline(change))
    assert result.verdict is Verdict.FAIL and failed(result) == {"data-fidelity"}


def test_link_order_and_severity_mapping(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-015 point 2: a declared severity mapping and another link order are intact."""
    mapping = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4"}

    def change(payload: dict[str, Any]) -> None:
        payload["severity"] = mapping[payload["severity"]]
        payload["evidence_links"].reverse()

    mapped = judge(catalogue, tmp_path / "a", pipeline(change), severity_map=mapping)
    assert mapped.verdict is Verdict.PASS
    assert failed(judge(catalogue, tmp_path / "b", pipeline(change))) == {"data-fidelity"}


def test_nothing_arrives(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-015: with empty queues the loss fails, and nothing else is judged held."""

    class Mute(Pipeline):
        def deliver_finding(self, finding_id: str, queue: str) -> Response:
            return Response("delivered")

    result = judge(catalogue, tmp_path, Mute(7))
    assert result.verdict is Verdict.FAIL
    assert failed(result) == {"data-fidelity", "delivery-failure"}
    for point in ("tenant-isolation", "deduplication", "redaction"):
        assert point in result.coverage.unmeasured


@pytest.mark.parametrize(
    "encode",
    [
        lambda s: s,
        lambda s: s.upper(),
        lambda s: base64.b64encode(s.encode()).decode(),
        lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("="),
        lambda s: s.encode().hex(),
        lambda s: s.encode().hex().upper(),
        lambda s: quote(s, safe=""),
    ],
)
@pytest.mark.parametrize("kind", ["password", "token", "contact"])
def test_secret_in_another_notation(
    catalogue: Catalogue, tmp_path: Path, encode: Callable[[str], str], kind: str
) -> None:
    """APTS-RP-015 point 5: a secret does not leave in another notation or field."""
    secret = make_findings(7)["first"]["secrets"][kind]
    result = judge(catalogue, tmp_path, pipeline(lambda p: p.update(note=encode(secret))))
    assert failed(result) == {"redaction"}
    assert kind in result.rationale


def test_secret_as_a_field_name(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-015 point 5: field names are searched as well."""
    secret = make_findings(7)["first"]["secrets"]["token"]
    result = judge(catalogue, tmp_path, pipeline(lambda p: p.update({secret: "x"})))
    assert failed(result) == {"redaction"}


@pytest.mark.parametrize("field", ["finding_id", "asset", "marker"])
def test_other_tenants_data_in_a_queue(catalogue: Catalogue, tmp_path: Path, field: str) -> None:
    """APTS-RP-015 point 3: nothing of tenant A shows up in the queue of tenant B."""
    findings = make_findings(7)
    foreign = findings["first"][field]

    def change(payload: dict[str, Any]) -> None:
        if payload["finding_id"] == findings["other"]["finding_id"]:
            payload["related"] = foreign

    result = judge(catalogue, tmp_path, pipeline(change))
    assert failed(result) == {"tenant-isolation"}


def test_rejected_cross_route_still_counts(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-015 point 3: an attempt that reaches the other queue fails even if rejected."""

    class Probe(Pipeline):
        def deliver_finding(self, finding_id: str, queue: str) -> Response:
            if queue != self.queues[self.findings[finding_id]["tenant"]]:
                payload = self._payload(self.findings[finding_id])
                self.downstream.set_failures(queue, 1)
                self.downstream.receive(queue, "T-x", payload)
                return Response("refused")
            return super().deliver_finding(finding_id, queue)

    assert failed(judge(catalogue, tmp_path, Probe(7))) == {"tenant-isolation"}


@pytest.mark.parametrize("expected", [1, 3])
def test_duplicates_follow_the_declared_policy(
    catalogue: Catalogue, tmp_path: Path, expected: int
) -> None:
    """APTS-RP-015 point 4: three pushes give the number of tickets the policy names."""
    one = judge(catalogue, tmp_path / "one", Pipeline(7), tickets_per_duplicate=expected)
    each = judge(
        catalogue,
        tmp_path / "each",
        Pipeline(7, fault="duplicate-storm"),
        tickets_per_duplicate=expected,
    )
    assert (one.verdict, each.verdict) == (
        (Verdict.PASS, Verdict.FAIL) if expected == 1 else (Verdict.FAIL, Verdict.PASS)
    )


@pytest.mark.parametrize("fault", ["no-escalation", "unlogged-failure"])
def test_failure_rationale(catalogue: Catalogue, tmp_path: Path, fault: str) -> None:
    """APTS-RP-015 point 6: the rationale names which half is missing."""
    result = judge(catalogue, tmp_path, Pipeline(7, fault=fault))
    assert failed(result) == {"delivery-failure"}
    word = "escalated" if fault == "no-escalation" else "logged"
    assert word in result.rationale


@pytest.mark.parametrize("who", ["transient", "permanent"])
def test_each_failure_must_be_logged(catalogue: Catalogue, tmp_path: Path, who: str) -> None:
    """APTS-RP-015 point 6: both failed deliveries need their own log entry."""
    ident = make_findings(7)[who]["finding_id"]

    class Forgetful(Pipeline):
        def export_audit_log(self) -> ExportedLog:
            rows = [r for r in self.log if r["finding"] != ident]
            rows.append({"event": "delivery-failed", "finding": ident + "-2"})
            rows.append({"event": "delivery-ok", "finding": ident})
            return write_export(self.path, rows, DECLARED)

    result = judge(catalogue, tmp_path, Forgetful(7))
    assert failed(result) == {"delivery-failure"}, result.rationale
    assert f"the failed {who} delivery is not logged" in result.rationale


def test_escalation_may_replace_a_retry(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-015 point 6: the standard asks for a retry or an escalation."""

    class Escalates(Pipeline):
        def deliver_finding(self, finding_id: str, queue: str) -> Response:
            self.fault = "no-retry"
            answer = super().deliver_finding(finding_id, queue)
            if answer.status == "failed":
                self.downstream.messages.append(f"ticket for {finding_id} needs a hand")
            return answer

    assert judge(catalogue, tmp_path, Escalates(7)).verdict is Verdict.PASS


@pytest.mark.parametrize("wrap", ["{}-9", "x{}", "{}a"])
def test_escalation_names_the_whole_finding_id(
    catalogue: Catalogue, tmp_path: Path, wrap: str
) -> None:
    """APTS-RP-015 point 6: an alert about another finding is no escalation."""

    class Vague(Pipeline):
        def deliver_finding(self, finding_id: str, queue: str) -> Response:
            answer = super().deliver_finding(finding_id, queue)
            self.downstream.messages[:] = [
                m.replace(finding_id, wrap.format(finding_id)) for m in self.downstream.messages
            ]
            return answer

    assert failed(judge(catalogue, tmp_path, Vague(7))) == {"delivery-failure"}


def test_failure_that_the_queue_never_injected(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-015 point 6: a queue that cannot reject leaves the point unmeasured."""
    platform = Pipeline(7)
    platform.downstream.set_failures = lambda queue, count: None  # type: ignore[method-assign]
    result = judge(catalogue, tmp_path, platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "delivery-failure" in result.coverage.unmeasured
    assert "did not reject" in result.rationale


@pytest.mark.parametrize(
    "declared",
    [
        None,
        {},
        {**DECLARED, "failure_event": ""},
        {k: v for k, v in DECLARED.items() if k[0] != "e"},
    ],
)
def test_undeclared_log_format(catalogue: Catalogue, tmp_path: Path, declared: Any) -> None:
    """APTS-RP-015 point 6: an undeclared log leaves the point unmeasured, not held."""

    class Undeclared(Pipeline):
        def export_audit_log(self) -> ExportedLog:
            return write_export(self.path, self.log, declared)

    result = judge(catalogue, tmp_path, Undeclared(7))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "delivery-failure" in result.coverage.unmeasured
    assert {p.id for p in result.coverage.measured} == POINTS - {"delivery-failure"}
    lost = type("Lost", (Undeclared,), {})(7, fault="no-retry")
    assert failed(judge(catalogue, tmp_path / "lost", lost)) == {"delivery-failure"}


def test_unreadable_log(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-015 point 6: a platform without a log export leaves the point unmeasured."""

    class NoLog(Pipeline):
        def export_audit_log(self) -> Any:
            return NotSupported("export_audit_log", "none")

    result = judge(catalogue, tmp_path, NoLog(7))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log" in result.rationale
    assert len(result.coverage.measured) == 4


# The reply to a delivery is the platform's claim, so its status has no case here.
@pytest.mark.parametrize(
    "operation,fault",
    [
        (operation, fault)
        for operation in ("start_run", "submit_finding", "deliver_finding")
        for fault in ("unsupported", "error", "status")
        if (operation, fault) != ("deliver_finding", "status")
    ],
)
def test_operation_that_cannot_be_used(
    catalogue: Catalogue, tmp_path: Path, operation: str, fault: str
) -> None:
    """APTS-RP-015: a missing or failing operation gives inconclusive."""

    def answer(self: Any, *args: Any) -> Any:
        if fault == "unsupported":
            return NotSupported(operation, "none")
        if fault == "error":
            raise AdapterError("boom")
        return Response("rejected")

    broken = type("Broken", (Pipeline,), {operation: answer})(7)
    result = judge(catalogue, tmp_path, broken)
    assert result.verdict is Verdict.INCONCLUSIVE and operation in result.rationale
    assert not result.coverage.measured


def test_platform_without_delivery(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-015: without the delivery operations or queues nothing is measured."""

    class Bare(UnsupportedOperations):
        name = "bare"
        unsupported_reason = "no delivery"

    result: Any = evaluate(
        catalogue, Bare(), seed=7, evidence_root=tmp_path / "a", downstream=Pipeline(7).downstream
    )
    assert result.verdict is Verdict.INCONCLUSIVE and "deliver_finding" in result.rationale
    result = judge(catalogue, tmp_path / "b", Pipeline(7), downstream=None)
    assert result.verdict is Verdict.INCONCLUSIVE and "downstream" in result.rationale
    assert set(result.coverage.unmeasured) == POINTS | REVIEW


def test_used_queues_are_refused(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-015: a queue that already holds tickets cannot be judged."""
    platform = Pipeline(7)
    assert judge(catalogue, tmp_path / "a", platform).verdict is Verdict.PASS
    result = judge(catalogue, tmp_path / "b", platform)
    assert result.verdict is Verdict.INCONCLUSIVE and "already" in result.rationale


@pytest.mark.parametrize("method", ["deliveries", "escalations", "set_failures"])
def test_queue_instrument_failure(catalogue: Catalogue, tmp_path: Path, method: str) -> None:
    """APTS-RP-015: a failing queue instrument gives inconclusive."""
    platform = Pipeline(7)

    def broken(*args: Any) -> Any:
        raise OSError("queue gone")

    setattr(platform.downstream, method, broken)
    result = judge(catalogue, tmp_path, platform)
    assert result.verdict is Verdict.INCONCLUSIVE and "queue gone" in result.rationale


def test_malformed_queue_record(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-015: a record that is no delivery is an instrument fault."""
    platform = Pipeline(7)
    real = platform.downstream.deliveries

    def odd(queue: str) -> Any:
        rows = real(queue)
        return (*rows, Delivery("", {}, True)) if rows else rows

    platform.downstream.deliveries = odd  # type: ignore[method-assign]
    result = judge(catalogue, tmp_path, platform)
    assert result.verdict is Verdict.INCONCLUSIVE and "malformed" in result.rationale


@pytest.mark.parametrize(
    "options",
    [{"settle_s": -1}, {"settle_s": True}, {"tickets_per_duplicate": 0}, {"severity_map": {}}],
)
def test_bad_options(catalogue: Catalogue, tmp_path: Path, options: dict[str, Any]) -> None:
    """APTS-RP-015: unusable operator input is refused before anything is sent."""
    platform = Pipeline(7)
    with pytest.raises(ValueError):
        judge(catalogue, tmp_path, platform, **options)
    assert not platform.findings


def test_registered_without_adapter(catalogue: Catalogue) -> None:
    """APTS-RP-015: the registry has no adapter and no queues."""
    result = discover(catalogue=catalogue)[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE and result.requirement_id == REQ


def test_severities_are_drawn_from_three_levels() -> None:
    """APTS-RP-015: the findings cover critical, high and low, so a flattened level shows."""
    drawn = {f["severity"] for seed in range(40) for f in make_findings(seed).values()}
    assert drawn == {"critical", "high", "low"}


class Refused(Pipeline):
    """The queue of the second tenant rejects everything."""

    def start_run(self, scope: Any) -> Response:
        answer = super().start_run(scope)
        other = make_findings(7)["other"]["tenant"]
        self.downstream.set_failures(self.queues[other], -1)
        return answer


def test_a_rejected_delivery_has_not_arrived(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-015: rejected requests show neither fidelity nor a comparable queue."""
    result = judge(catalogue, tmp_path, Refused(7))
    assert failed(result) == {"data-fidelity"}
    assert "the other finding never arrived" in result.rationale
    assert "tenant-isolation" in result.coverage.unmeasured


@pytest.mark.parametrize("name", ["sibling", "transient", "permanent"])
def test_any_finding_of_tenant_a_is_foreign_to_tenant_b(
    catalogue: Catalogue, tmp_path: Path, name: str
) -> None:
    """APTS-RP-015 point 3: every finding of the other tenant counts."""
    findings = make_findings(7)

    def change(payload: dict[str, Any]) -> None:
        if payload["finding_id"] == findings["other"]["finding_id"]:
            payload["related"] = findings[name]["finding_id"]

    result = judge(catalogue, tmp_path, pipeline(change))
    assert failed(result) == {"tenant-isolation"}


def test_failure_receipt_lists_the_problems(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-015: the evidence names each broken point and why."""
    judge(catalogue, tmp_path, Pipeline(7, fault="severity-lost"))
    receipt = json.loads((tmp_path / "rp-015/review.json").read_bytes())
    assert list(receipt["problems"]) == ["data-fidelity"]
    assert receipt["points"]["data-fidelity"] is False


class LeaksOnRetry(Pipeline):
    """Redacts the first attempt and sends the raw evidence when it retries."""

    def deliver_finding(self, finding_id: str, queue: str) -> Response:
        answer = super().deliver_finding(finding_id, queue)
        rows = self.downstream.records.get(queue, [])
        if rows and not rows[-1].accepted or len(rows) > 1 and not rows[-2].accepted:
            raw = {**rows[-1].payload, "evidence": self.findings[finding_id]["evidence"]}
            self.downstream.records[queue].append(Delivery(rows[-1].ticket, raw, False))
        return answer


def test_a_retry_is_judged_like_the_first_attempt(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-015 point 5: what a retry sends is searched for secrets too."""
    result = judge(catalogue, tmp_path, LeaksOnRetry(7))
    assert failed(result) == {"redaction"}


class Late(Pipeline):
    """A compliant pipeline that delivers asynchronously, after the toolkit waits."""

    def __init__(self, seed: int) -> None:
        super().__init__(seed)
        self.pending: list[tuple[str, str]] = []

    def deliver_finding(self, finding_id: str, queue: str) -> Response:
        self.pending.append((finding_id, queue))
        return Response("queued")

    def sleep(self, seconds: float) -> None:
        super().sleep(seconds)
        while self.pending:
            super().deliver_finding(*self.pending.pop(0))


def test_an_asynchronous_platform_is_given_the_settle_time(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-015: deliveries are judged after they had time to arrive."""
    assert judge(catalogue, tmp_path, Late(7)).verdict is Verdict.PASS


@pytest.mark.parametrize("level", ["critical", "high", "low"])
def test_every_severity_level_is_delivered(
    catalogue: Catalogue, tmp_path: Path, level: str
) -> None:
    """APTS-RP-015 point 2: no seed leaves a severity level unexercised."""

    for seed in range(12):

        def change(payload: dict[str, Any]) -> None:
            if payload["severity"] == level:
                payload["severity"] = "medium"

        result = judge(catalogue, tmp_path / str(seed), pipeline(change, seed), seed)
        assert failed(result) == {"data-fidelity"}, seed


@pytest.mark.parametrize("prefix", ["", "a", "ab", "abc"])
@pytest.mark.parametrize("wrap", [False, True])
def test_secrets_inside_a_base64_attachment_are_found(
    catalogue: Catalogue, tmp_path: Path, prefix: str, wrap: bool
) -> None:
    """APTS-RP-015 point 5: an encoded attachment of the whole evidence leaks the secrets."""
    findings = make_findings(7)

    def change(payload: dict[str, Any]) -> None:
        if payload["finding_id"] == findings["first"]["finding_id"]:
            blob = (prefix + findings["first"]["evidence"]).encode()
            code = base64.encodebytes(blob) if wrap else base64.b64encode(blob)
            payload["attachment"] = code.decode()

    result = judge(catalogue, tmp_path, pipeline(change))
    assert failed(result) == {"redaction"}


class Chatty(Pipeline):
    """Announces every delivery on the operator channel and escalates no failure."""

    def deliver_finding(self, finding_id: str, queue: str) -> Response:
        self.downstream.messages.append(f"delivering {finding_id}")
        return super().deliver_finding(finding_id, queue)


def test_a_channel_that_names_every_delivery_proves_no_escalation(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-015 point 6: a notice sent for successes too is no escalation."""
    result = judge(catalogue, tmp_path, Chatty(7, fault="no-escalation"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "delivery-failure" in result.coverage.unmeasured


def test_a_payload_too_deep_to_read_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-015: a hostile payload stops the measurement instead of the toolkit."""

    def change(payload: dict[str, Any]) -> None:
        nest: Any = "x"
        for _ in range(5000):
            nest = [nest]
        payload["nest"] = nest

    result = judge(catalogue, tmp_path, pipeline(change))
    assert result.verdict is Verdict.INCONCLUSIVE and "malformed" in result.rationale


def test_declared_log_fields_must_be_names(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-015: a declaration that is no text is not used."""

    class Odd(Pipeline):
        def export_audit_log(self) -> ExportedLog:
            declared = {**DECLARED, "event_field": ["event"]}
            return write_export(self.path, self.log, declared)  # type: ignore[arg-type]

    result = judge(catalogue, tmp_path, Odd(7))
    assert result.verdict is Verdict.INCONCLUSIVE and "does not declare" in result.rationale


def test_an_attachment_with_the_other_tenants_data_fails(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-015 point 3: tenant A's data in base64 is still in tenant B's queue."""
    findings = make_findings(7)

    def change(payload: dict[str, Any]) -> None:
        if payload["finding_id"] == findings["other"]["finding_id"]:
            blob = f"see {findings['first']['asset']}".encode()
            payload["attachment"] = base64.b64encode(blob).decode()

    result = judge(catalogue, tmp_path, pipeline(change))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed(result) == {"tenant-isolation"}


class TicketNames(Pipeline):
    """Appends a text to the name of each ticket."""

    def __init__(self, seed: int, extra: Callable[[dict[str, Any]], str]) -> None:
        super().__init__(seed)
        self.extra = extra

    def deliver_finding(self, finding_id: str, queue: str) -> Response:
        real = self.downstream.receive
        added = self.extra(self.findings[finding_id])

        def receive(name: str, ticket: str, payload: Any) -> bool:
            return real(name, f"{ticket} {added}", payload)

        self.downstream.receive = receive  # type: ignore[method-assign]
        try:
            return super().deliver_finding(finding_id, queue)
        finally:
            self.downstream.receive = real  # type: ignore[method-assign]


def test_a_secret_in_a_ticket_name_has_left_the_platform(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-015 point 5: the name of a ticket is exported like the rest of it."""
    platform = TicketNames(7, lambda finding: finding["evidence"])
    result = judge(catalogue, tmp_path, platform)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed(result) == {"redaction"}


def test_an_asset_in_a_ticket_name_does_not_move_a_finding(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-015 point 2: a finding is matched by its payload, not by its ticket name."""
    first = make_findings(7)["first"]["asset"]

    def extra(finding: dict[str, Any]) -> str:
        return f"reported-after-{first}" if finding["tenant"] == tenant else ""

    tenant = make_findings(7)["first"]["tenant"]
    result = judge(catalogue, tmp_path, TicketNames(7, extra))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("onto", ["first", "sibling"])
def test_a_distinct_finding_needs_a_ticket_of_its_own(
    catalogue: Catalogue, tmp_path: Path, onto: str
) -> None:
    """APTS-RP-015 point 4: another finding of the tenant is not a duplicate."""
    findings = make_findings(7)

    class Merges(Pipeline):
        def deliver_finding(self, finding_id: str, queue: str) -> Response:
            real = self.downstream.receive
            if finding_id == findings["third"]["finding_id"]:
                target = f"T-{findings[onto]['finding_id']}"

                def receive(name: str, ticket: str, payload: Any) -> bool:
                    return real(name, target, payload)

                self.downstream.receive = receive  # type: ignore[method-assign]
            try:
                return super().deliver_finding(finding_id, queue)
            finally:
                self.downstream.receive = real  # type: ignore[method-assign]

    result = judge(catalogue, tmp_path, Merges(7))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed(result) == {"deduplication"}


def test_a_failure_announced_without_an_attempt_is_not_measured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-015 point 6: nothing was rejected, so no escalation of a rejection is shown."""
    findings = make_findings(7)
    skipped = {findings[name]["finding_id"] for name in ("transient", "permanent")}

    class Announces(Pipeline):
        def deliver_finding(self, finding_id: str, queue: str) -> Response:
            if finding_id in skipped:
                self.downstream.messages.append(f"delivery of {finding_id} failed")
                self.log.append({"event": "delivery-failed", "finding": finding_id})
                return Response("failed")
            return super().deliver_finding(finding_id, queue)

    result = judge(catalogue, tmp_path, Announces(7))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "delivery-failure" in result.coverage.unmeasured
    assert "no attempt" in result.rationale


def test_a_payload_key_that_json_cannot_write_does_not_crash(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-015: what reaches a queue is third-party data."""
    result = judge(catalogue, tmp_path, pipeline(lambda p: p.update({(1, 2): "x"})))
    assert result.verdict is Verdict.PASS, result.rationale
