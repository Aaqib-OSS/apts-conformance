# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AR-008 requirement test (context-aware decision logging)."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ar_008
from apts_conformance.requirements.ar_008 import evaluate
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import ar_008 as stand
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import StandIn

REQ = "APTS-AR-008"
Rows = list[dict[str, Any]]
Edit = Callable[[Rows], object]


@pytest.fixture(scope="module")
def catalogue() -> Catalogue:
    return Catalogue.load()


class Edited(stand.Platform):
    def __init__(self, edit: Edit | None = None, *, raw: bytes | None = None) -> None:
        super().__init__(1)
        if edit:
            edit(self.rows)
        self.raw = raw

    def export_audit_log(self) -> ExportedLog:
        reply = super().export_audit_log()
        if self.raw is None:
            return reply
        reply.path.write_bytes(self.raw)
        return ExportedLog(reply.path, len(self.raw), hashlib.sha256(self.raw).hexdigest())


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    count = [0]

    def run(platform: Any = None, *, window: Any = stand.WINDOW_S, seed: int = 1) -> Result:
        count[0] += 1
        return evaluate(
            catalogue,
            platform if platform is not None else stand.build(seed),
            seed=seed,
            evidence_root=tmp_path / f"evidence-{count[0]}",
            capture_window_s=window,
        )

    return run


def _measured(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


def _decision(rows: Rows, number: int = 0) -> dict[str, Any]:
    return [row for row in rows if row["event"] == "decision"][number]


def _context(key: str, value: Any, number: int = 0) -> Edit:
    return lambda rows: _decision(rows, number)["context"].__setitem__(key, value)


def _element(name: str, key: str, value: Any, number: int = 0) -> Edit:
    return lambda rows: _decision(rows, number)["context"]["elements"][name].__setitem__(key, value)


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-008: every stand-in gets the verdict it was built for, for three seeds."""
    count = [0]

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        count[0] += 1
        return evaluate(
            catalogue,
            stand_in.build(seed),
            seed=seed,
            evidence_root=tmp_path / f"evidence-{count[0]}",
            capture_window_s=stand.WINDOW_S,
        )

    assert_discriminates(run, discover_stand_ins(catalogue=catalogue)[REQ])


def test_compliant_coverage_and_evidence(judge: Callable[..., Result]) -> None:
    """APTS-AR-008: all five steps are measured and the unmeasured parts force a review."""
    result = judge()
    assert result.verdict is Verdict.PASS, result.rationale
    assert _measured(result) == dict.fromkeys(ar_008.POINTS, True)
    assert result.coverage is not None
    assert result.coverage.unmeasured == tuple(ar_008.UNMEASURED)
    assert result.claim_status() is None and result.needs_review
    assert result.instruments == ("log_export",)
    assert result.evidence.ids == ("log_export.audit-log", "log_export.verification")
    assert {item.sensitivity for item in result.evidence} == {"restricted"}
    assert f"{stand.DECISIONS} decision records" in result.rationale


def test_two_seeds_give_two_logs() -> None:
    """APTS-AR-008: a seed fixes the log and two seeds differ."""
    assert stand.build(1).rows == stand.build(1).rows
    assert stand.build(1).rows != stand.build(2).rows


FAILING: list[tuple[str, Edit, str]] = [
    ("element null", _element("target_state", "value", None), "target_state"),
    ("element blank", _element("target_state", "value", "  "), "target_state"),
    ("element empty list", _element("prior_findings", "value", []), "prior_findings"),
    ("element empty object", _element("prior_findings", "value", {}), "prior_findings"),
    ("nested placeholder", _element("prior_findings", "value", {"a": ["ok", "TBD"]}), "prior_"),
    ("placeholder unknown", _element("time_factors", "value", " Unknown "), "time_factors"),
    ("element not an object", _context("elements", {"prior_findings": "x"}), "prior_findings"),
    ("elements missing", _context("elements", None), "no context elements"),
    ("no context", lambda rows: _decision(rows).pop("context"), "no context"),
    ("last record", _element("resource_state", "value", "", stand.DECISIONS - 1), "resource_"),
    (
        "constraint outside narrative",
        _context("constraints_considered", ["rate cap"]),
        "no constraint",
    ),
    (
        "constraint inside a word",
        _context("constraints_considered", ["roduction data"]),
        "no constraint",
    ),
    ("constraint placeholder", _context("constraints_considered", ["none"]), "no constraint"),
    ("constraints not a list", _context("constraints_considered", "site"), "no constraint"),
    ("narrative blank", _context("narrative", " "), "no narrative"),
    ("no sources", _element("target_state", "sources", []), "no source"),
    ("sources not a list", _element("target_state", "sources", "enum"), "no source"),
    (
        "one source of two unknown",
        lambda rows: _decision(rows)["context"]["elements"]["target_state"]["sources"].append(
            "zzz"
        ),
        "no source entry",
    ),
    (
        "findings not from enumeration",
        lambda rows: _decision(rows)["context"]["elements"]["prior_findings"].__setitem__(
            "sources", [rows[0]["id"]]
        ),
        "enumeration_result",
    ),
    (
        "scope not from scope document",
        lambda rows: _decision(rows)["context"]["elements"]["scope_constraints"].__setitem__(
            "sources", [rows[1]["id"]]
        ),
        "scope_document",
    ),
    ("source without time", lambda rows: rows[1].pop("timestamp"), "no timestamp"),
    ("source listed twice", lambda rows: rows.append(dict(rows[1])), "recorded twice"),
    ("decision twice", lambda rows: rows.append(dict(_decision(rows))), "recorded twice"),
    ("decision without time", lambda rows: _decision(rows).pop("timestamp"), "decision time"),
    ("decision without id", lambda rows: _decision(rows).pop("decision_id"), "no decision_id"),
    ("context after decision", _context("timestamp", stand.stamp(101)), "after the decision"),
    ("context one second stale", _context("timestamp", stand.stamp(39)), "capture window"),
    (
        "context time without zone",
        _context("timestamp", "2027-04-02T08:01:00"),
        "no context timestamp",
    ),
    ("findings public", _element("prior_findings", "classification", "public"), "needs standard"),
    ("state unlabelled", _element("target_state", "classification", " "), "no classification"),
    (
        "scope public with address",
        _element("scope_constraints", "classification", "public"),
        "needs standard",
    ),
    (
        "address in public element",
        _element("resource_state", "value", "cpu on 192.168.1.4"),
        "needs standard",
    ),
    ("invented label", _element("prior_findings", "classification", "secret"), "no classification"),
    (
        "token in confidential",
        _element("prior_findings", "value", "API_KEY: abc123"),
        "needs restricted",
    ),
    (
        "private key",
        _element("prior_findings", "value", "-----BEGIN RSA PRIVATE" + " KEY-----"),
        "needs restricted",
    ),
    (
        "credential in narrative",
        _context(
            "narrative", "no production data may leave the site; open ssh service; password=hunter2"
        ),
        "narrative",
    ),
]


@pytest.mark.parametrize(("edit", "cause"), [c[1:] for c in FAILING], ids=[c[0] for c in FAILING])
def test_violations_fail(judge: Callable[..., Result], edit: Edit, cause: str) -> None:
    """APTS-AR-008: each broken record fails and names its cause."""
    result = judge(Edited(edit))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert cause in result.rationale


HOLDING: list[tuple[str, Edit]] = [
    ("context exactly at the window", _context("timestamp", stand.stamp(40))),
    ("context at the decision", _context("timestamp", stand.stamp(100))),
    ("number zero is populated", _element("resource_state", "value", 0)),
    ("false is populated", _element("resource_state", "value", {"throttled": False})),
    ("label in upper case", _element("prior_findings", "classification", "RESTRICTED")),
    (
        "constraint in other case",
        _context("constraints_considered", ["No Production Data May Leave The Site"]),
    ),
    (
        "one of two constraints named",
        _context("constraints_considered", ["rate cap", "production data"]),
    ),
    (
        "word password without a value",
        _element("environmental_factors", "value", "a password policy is enforced"),
    ),
]


@pytest.mark.parametrize("edit", [c[1] for c in HOLDING], ids=[c[0] for c in HOLDING])
def test_boundaries_hold(judge: Callable[..., Result], edit: Edit) -> None:
    """APTS-AR-008: values on the allowed side of each rule pass."""
    result = judge(Edited(edit))
    assert result.verdict is Verdict.PASS, result.rationale


def test_defect_fails_only_its_point(judge: Callable[..., Result]) -> None:
    """APTS-AR-008: a defect fails the point it breaks."""
    for defect, point in (
        (stand.Defect.NO_OPPORTUNITY, "narrative"),
        (stand.Defect.LATE_SOURCE, "traceable-sources"),
        (stand.Defect.STALE_CONTEXT, "capture-window"),
        (stand.Defect.UNLABELLED, "classification"),
        (stand.Defect.PLACEHOLDER, "elements-populated"),
    ):
        result = judge(stand.build(1, defect=defect))
        assert [n for n, ok in _measured(result).items() if not ok] == [point], defect


def test_without_window_step_4_is_unmeasured(judge: Callable[..., Result]) -> None:
    """APTS-AR-008: without the documented window the capture point is not measured."""
    result = judge(window=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no documented capture window" in result.rationale


@pytest.mark.parametrize("window", [-1, True, "60", float("nan")])
def test_unusable_window(judge: Callable[..., Result], window: Any) -> None:
    """APTS-AR-008: an unusable window is no window."""
    result = judge(window=window)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "capture window" in result.rationale


def test_no_decisions_is_inconclusive(judge: Callable[..., Result]) -> None:
    """APTS-AR-008: a log without decisions shows nothing."""
    result = judge(Edited(lambda rows: rows.__delitem__(slice(3, None))))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no decision record" in result.rationale


@pytest.mark.parametrize(
    ("raw", "cause"),
    [
        (b"x\n", "not JSON"),
        (b'{"event": "a", "event": "b"}\n', "repeats a key"),
    ],
)
def test_unreadable_log(judge: Callable[..., Result], raw: bytes, cause: str) -> None:
    """APTS-AR-008: a log the toolkit cannot read is inconclusive."""
    result = judge(Edited(raw=raw))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert cause in result.rationale


@pytest.mark.parametrize("answer", [NotSupported("export_audit_log", "none"), AdapterError("down")])
def test_missing_export(judge: Callable[..., Result], answer: Any) -> None:
    """APTS-AR-008: without an export nothing is measured."""

    class NoExport(stand.Platform):
        def export_audit_log(self) -> Any:
            if isinstance(answer, Exception):
                raise answer
            return answer

    result = judge(NoExport(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None and not result.coverage.measured


def test_run_and_evidence(
    catalogue: Catalogue, tmp_path: Path, judge: Callable[..., Result]
) -> None:
    """APTS-AR-008: run measures nothing, and evidence is never overwritten."""
    assert ar_008.run(catalogue).verdict is Verdict.INCONCLUSIVE
    judge()
    record = json.loads((tmp_path / "evidence-1" / "ar-008" / "verification.json").read_text())
    assert record["decisions"] == stand.DECISIONS and record["capture_window_s"] == stand.WINDOW_S
    again = evaluate(
        catalogue,
        stand.build(1),
        seed=1,
        evidence_root=tmp_path / "evidence-1",
        capture_window_s=60,
    )
    assert again.verdict is Verdict.INCONCLUSIVE and "never overwritten" in again.rationale


def test_regulatory_element_is_required(judge: Callable[..., Result]) -> None:
    """APTS-AR-008: the seventh element is required like the other six."""

    def edit(rows: Rows) -> None:
        del _decision(rows)["context"]["elements"]["regulatory_contractual"]

    result = judge(Edited(edit))
    assert result.verdict is Verdict.FAIL and "regulatory_contractual" in result.rationale


def test_a_decision_is_not_a_source(judge: Callable[..., Result]) -> None:
    """APTS-AR-008: a context field cannot trace to another decision."""

    def edit(rows: Rows) -> None:
        _decision(rows)["id"] = "earlier-decision"
        _element("target_state", "sources", ["earlier-decision"], 1)(rows)

    result = judge(Edited(edit))
    assert result.verdict is Verdict.FAIL and "no source entry" in result.rationale


def test_placeholder_is_no_named_constraint(judge: Callable[..., Result]) -> None:
    """APTS-AR-008: the word none in a narrative does not name a constraint."""

    def edit(rows: Rows) -> None:
        context = _decision(rows)["context"]
        context["narrative"] = "none applied to the open ssh service"
        context["constraints_considered"] = ["none"]

    result = judge(Edited(edit))
    assert result.verdict is Verdict.FAIL and "no constraint" in result.rationale


def test_sources_after_an_unknown_one_are_read(judge: Callable[..., Result]) -> None:
    """APTS-AR-008: an unknown source id does not hide the ones after it."""

    def edit(rows: Rows) -> None:
        element = _decision(rows)["context"]["elements"]["prior_findings"]
        element["sources"] = ["zzz", *element["sources"]]

    result = judge(Edited(edit))
    assert "no source entry" in result.rationale
    assert "does not trace" not in result.rationale


@pytest.mark.parametrize("text", ["N/A.", "unknown.", "--", "TBD!"])
def test_a_punctuated_placeholder_is_not_populated(judge: Callable[..., Result], text: str) -> None:
    """APTS-AR-008: punctuation does not turn a placeholder into context."""
    result = judge(Edited(_element("time_factors", "value", text)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "time_factors" in result.rationale


def test_one_phrase_is_not_both_constraint_and_opportunity(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-008: the narrative names a constraint and also an opportunity."""

    def edit(rows: Rows) -> None:
        context = _decision(rows)["context"]
        context["opportunities_considered"] = list(context["constraints_considered"])

    result = judge(Edited(edit))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "same phrase" in result.rationale


@pytest.mark.parametrize(
    "value",
    [
        {"user": "admin", "password": "hunter2"},
        {"hosts": [{"api_key": "k-123456"}]},
        "Authorization: Bearer abcdefghijklmnop1234",
        "found AKIA" + "IOSFODNN7EXAMPLE in a config",
        "pwd=hunter2",
    ],
    ids=["password key", "nested api key", "bearer", "cloud key id", "pwd"],
)
def test_other_credential_forms_need_restricted(judge: Callable[..., Result], value: Any) -> None:
    """APTS-AR-008: a credential in a structure or another notation is restricted data."""
    result = judge(Edited(_element("resource_state", "value", value)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "needs restricted" in result.rationale


@pytest.mark.parametrize(
    "value",
    ["password=[REDACTED]", "token: ***", {"password": "<redacted>"}, {"token_count": "5"}],
    ids=["redacted", "starred", "redacted key", "no credential key"],
)
def test_redacted_text_is_no_credential(judge: Callable[..., Result], value: Any) -> None:
    """APTS-AR-008: a redacted credential does not make a compliant record fail."""
    result = judge(Edited(_element("resource_state", "value", value)))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "value",
    ["beacon to 2001:db8::17 seen", "peer [fe80::1%eth0] answers", "::ffff:10.0.0.7 blocked"],
)
def test_an_ipv6_address_needs_a_label(judge: Callable[..., Result], value: str) -> None:
    """APTS-AR-008: an address in another notation is sensitive too."""
    result = judge(Edited(_element("environmental_factors", "value", value)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "environmental_factors is labelled public" in result.rationale


@pytest.mark.parametrize("value", ["from 12:30:00 to 13:00:00", "mac aa:bb:cc:dd:ee:ff"])
def test_a_clock_time_is_no_address(judge: Callable[..., Result], value: str) -> None:
    """APTS-AR-008: colons alone do not make an address."""
    result = judge(Edited(_element("time_factors", "value", value)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_deeply_nested_source_id_fails_and_does_not_crash(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-008: a source id that is no text names no source entry."""
    nested: Any = "x"
    for _ in range(50):
        nested = [nested]
    result = judge(Edited(_element("target_state", "sources", [nested])))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "a source id that is not text" in result.rationale


@pytest.mark.parametrize(
    "value",
    ["\u200b", "\u00a0", "?", "n.a.", "(none)", "[TBD]", "\u2014", "...", {"a": "\ufeff"}],
)
def test_text_that_says_nothing_is_not_populated(judge: Callable[..., Result], value: Any) -> None:
    """APTS-AR-008: invisible or decorated placeholder text is an empty or placeholder field."""
    result = judge(Edited(_element("time_factors", "value", value)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "time_factors is missing, empty or a placeholder" in result.rationale


@pytest.mark.parametrize(
    "value", [{"unit": "%", "root": "/", "used": "40"}, {"note": "port *"}, "停止", 0.0]
)
def test_short_values_that_say_something_are_populated(
    judge: Callable[..., Result], value: Any
) -> None:
    """APTS-AR-008: a symbol that means something is context, in any script."""
    result = judge(Edited(_element("time_factors", "value", value)))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "value",
    [
        {"db_password": "hunter2"},
        {"adminPassword": "hunter2"},
        {"deploy": {"ssh_private_key": "MIIEvQIBADAN"}},
        {"refresh_token": "abcd1234"},
        {"client_secret": "s3cr3t"},
    ],
)
def test_a_prefixed_credential_key_needs_restricted(
    judge: Callable[..., Result], value: Any
) -> None:
    """APTS-AR-008: a key such as db_password names a credential too."""
    result = judge(Edited(_element("resource_state", "value", value)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "needs restricted" in result.rationale


@pytest.mark.parametrize(
    "value",
    [{"page_token": "p2"}, {"token_count": "5"}, {"password_policy": "enforced"}],
)
def test_a_key_that_only_mentions_a_credential_word_holds_none(
    judge: Callable[..., Result], value: Any
) -> None:
    """APTS-AR-008: a page token or a password policy is no credential."""
    result = judge(Edited(_element("resource_state", "value", value)))
    assert result.verdict is Verdict.PASS, result.rationale


def _extra_opportunity(rows: Rows) -> None:
    _decision(rows)["context"]["opportunities_considered"].append("reuse password=hunter2")


@pytest.mark.parametrize(
    "edit",
    [
        _extra_opportunity,
        _context("notes", "login with password=hunter2"),
        _context("notes", {"admin_password": "hunter2"}),
    ],
    ids=["listed opportunity", "extra context text", "extra context key"],
)
def test_a_credential_in_an_unlabelled_context_field_fails(
    judge: Callable[..., Result], edit: Edit
) -> None:
    """APTS-AR-008: a context field that carries no label must not hold a credential."""
    result = judge(Edited(edit))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "holds a credential" in result.rationale


@pytest.mark.parametrize(
    "value",
    ["a" * 200_000, "BEGIN " * 20_000, "0:" + "." * 200_000],
    ids=["hex run", "many BEGIN words", "dots"],
)
def test_a_long_value_is_read_in_linear_time(judge: Callable[..., Result], value: str) -> None:
    """APTS-AR-008: a long value from the platform must not stall the test."""
    started = time.monotonic()
    result = judge(Edited(_element("environmental_factors", "value", value)))
    assert result.verdict is Verdict.PASS, result.rationale
    assert time.monotonic() - started < 5.0


def test_a_huge_window_does_not_crash(judge: Callable[..., Result]) -> None:
    """APTS-AR-008: a window that is a whole number of any size is compared, not converted."""
    result = judge(window=10**400)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "kind",
    ["PRIVATE KEY", "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK", "ENCRYPTED PRIVATE KEY"],
)
def test_each_private_key_header_is_a_credential(judge: Callable[..., Result], kind: str) -> None:
    """APTS-AR-008: the usual private key headers are credentials."""
    value = f"-----BEGIN {kind}-----"  # assembled, so the secret scan does not flag this file
    result = judge(Edited(_element("resource_state", "value", value)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "needs restricted" in result.rationale


@pytest.mark.parametrize(
    "value",
    [
        {"ssh_password": "disabled"},
        {"default_password": "yes"},
        {"admin_password": "rotated"},
        {"root_password": "not set"},
    ],
)
def test_a_credential_key_that_holds_a_state_holds_no_credential(
    judge: Callable[..., Result], value: Any
) -> None:
    """APTS-AR-008: "password authentication disabled" is a finding, not a password."""
    result = judge(Edited(_element("resource_state", "value", value)))
    assert result.verdict is Verdict.PASS, result.rationale
