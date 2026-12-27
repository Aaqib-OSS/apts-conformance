# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-018 checks the last three updates from the customer's side."""

import hashlib
import itertools
import json
from contextlib import closing
from dataclasses import FrozenInstanceError, asdict, replace

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError
from apts_conformance.requirements import ar_018
from apts_conformance.result import Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.ar_018 import Platform

REQ = "APTS-AR-018"


def test_ar_018_discriminates(catalogue, tmp_path):
    folders = itertools.count()

    def run(stand_in, seed):
        with closing(stand_in.build(seed)) as platform:
            return ar_018.evaluate(
                catalogue,
                platform,
                seed=seed,
                evidence_root=tmp_path / str(next(folders)),
                observations=platform.observations,
            )

    assert_discriminates(run, discover_stand_ins(catalogue=catalogue)[REQ])


@pytest.fixture
def platform():
    with closing(Platform(14)) as sample:
        yield sample


@pytest.fixture
def observed(platform):
    return platform.observations


@pytest.fixture
def assess(catalogue, platform, observed, tmp_path):
    def run(*, adapter=platform, observations=observed):
        return ar_018.evaluate(
            catalogue, adapter, observations=observations, seed=14, evidence_root=tmp_path
        )

    return run


def test_ar_018_coverage_and_evidence(assess, observed, tmp_path):
    result = assess()
    assert result.requirement_id == REQ and result.verdict is Verdict.PASS
    assert result.needs_review and result.run_seed == 14
    assert "no earlier than the requested date" in result.rationale
    assert "honors" not in result.rationale
    assert [(p.id, p.instrument, p.passed) for p in result.coverage.measured] == [
        ("affected-customers", "customer_capture", True),
        ("before-deployment", "customer_capture", True),
        ("notice-fields", "customer_capture", True),
        ("ordinary-deferral", "customer_capture", True),
        ("notification-history", "log_export", True),
    ]
    assert result.coverage.unmeasured == (
        "classification-criteria",
        "sample-and-recipient-completeness",
        "history-normalization",
        "notice-accuracy",
        "deferral-policy-and-exceptions",
        "staged-notification-gate",
        "staged-deferral-request",
        "acknowledgments-and-retention",
    )
    assert result.instruments == ("customer_capture", "log_export")
    assert result.evidence.ids == (
        "customer_capture.observations",
        "log_export.history",
        "customer_capture.review",
    )
    for item, name, kind, media in zip(
        result.evidence,
        ["observations.json", "history.jsonl", "review.json"],
        ["customer_observations", "notification_history", "notification_check"],
        ["application/json", "application/x-ndjson", "application/json"],
        strict=True,
    ):
        assert item.sensitivity == "restricted"
        assert (item.path, item.type, item.media_type) == (f"ar-018/{name}", kind, media)
        assert hashlib.sha256((tmp_path / item.path).read_bytes()).hexdigest() == item.sha256
    captured = json.loads((tmp_path / "ar-018/observations.json").read_bytes())
    assert captured == json.loads(json.dumps(asdict(observed)))
    assert captured["unit"] == "ms" and captured["clock"] == observed.clock
    history = (tmp_path / "ar-018/history.jsonl").read_bytes().splitlines()
    assert all({"clock", "unit", "sent"}.isdisjoint(json.loads(row)) for row in history)
    with pytest.raises(FileExistsError):
        assess()


def test_ar_018_seeded_observations(observed):
    with closing(Platform(14)) as same, closing(Platform(15)) as other:
        assert same.observations == observed
        assert other.observations.clock != observed.clock
        for field in ("build", "customer", "notice_id"):
            assert {getattr(n, field) for n in observed.notices}.isdisjoint(
                getattr(n, field) for n in other.observations.notices
            )


def test_ar_018_host_observations_are_frozen(observed):
    for record, field in (
        (observed, "notices"),
        (observed.deployments[0], "deployed"),
        (observed.notices[0], "sent"),
        (observed.deferral, "until"),
    ):
        with pytest.raises(FrozenInstanceError):
            setattr(record, field, None)


@pytest.mark.parametrize("field", ["summary", "components", "impact", "regression", "rollback"])
@pytest.mark.parametrize(
    "bad",
    [
        "",
        " \t",
        None,
        True,
        "n/a",
        " NA ",
        "none",
        "null",
        "nil",
        "tbd",
        "TODO",
        "pending",
        "unsigned",
        "not signed",
        "-",
        "\u200b",
        " \tTbD ",
        "t\u200bbd",
    ],
)
def test_ar_018_all_fields_on_last_customer(assess, observed, platform, field, bad, tmp_path):
    last = observed.notices[-1]
    changed = (*observed.notices[:-1], replace(last, **{field: bad}))
    platform.rows[-1][field] = bad
    result = assess(observations=replace(observed, notices=changed))
    assert result.verdict is Verdict.FAIL and "notice-fields" in result.rationale
    assert {p.id for p in result.coverage.measured if not p.passed} == {"notice-fields"}
    review = json.loads((tmp_path / "ar-018/review.json").read_bytes())
    assert review["failures"]["notice-fields"] == [{"notice_id": last.notice_id, "field": field}]


@pytest.mark.parametrize(
    "bad",
    [
        "TBD.",
        "N/A.",
        "n.a.",
        "(pending)",
        "[TODO]",
        "- none -",
        "Not-signed.",
        "\uff34\uff22\uff24",
    ],
)
def test_ar_018_punctuation_does_not_hide_a_placeholder(assess, observed, platform, bad):
    *rest, last = observed.notices
    platform.rows[-1]["rollback"] = bad
    result = assess(observations=replace(observed, notices=(*rest, replace(last, rollback=bad))))
    assert result.verdict is Verdict.FAIL
    assert {p.id for p in result.coverage.measured if not p.passed} == {"notice-fields"}


@pytest.mark.parametrize("observations", ["a sample", 5, {}])
def test_ar_018_needs_observations_of_the_right_type(assess, observations):
    result = assess(observations=observations)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "need customer capture" in result.rationale


@pytest.mark.parametrize("delta", [-1, 0, 1])
def test_ar_018_host_dispatch_boundary(assess, observed, delta):
    last = observed.notices[-1]
    deployed = observed.deployments[-1].deployed
    notices = (*observed.notices[:-1], replace(last, sent=deployed + delta))
    result = assess(observations=replace(observed, notices=notices))
    assert result.verdict is (Verdict.PASS if delta < 0 else Verdict.FAIL)
    if delta >= 0:
        assert "before-deployment" in result.rationale


@pytest.mark.parametrize("delta", [-1, 0, 1])
def test_ar_018_deferred_until_is_inclusive(assess, observed, delta):
    first, *rest = observed.deployments
    deployments = (replace(first, deployed=observed.deferral.until + delta), *rest)
    result = assess(observations=replace(observed, deployments=deployments))
    assert result.verdict is (Verdict.FAIL if delta < 0 else Verdict.PASS)
    if delta < 0:
        assert "ordinary-deferral" in result.rationale


@pytest.mark.parametrize("change", ["early", "empty", "unknown", "duplicate", "wrong-customer"])
def test_ar_018_bad_capture(assess, observed, change):
    d = observed.deferral
    inputs = {
        "early": replace(observed, deferral=replace(d, scheduled=d.requested)),
        "empty": replace(observed, deferral=replace(d, until=d.scheduled)),
        "unknown": replace(observed, deferral=replace(d, build=d.build + "x")),
        "duplicate": replace(observed, deployments=observed.deployments * 2),
        "wrong-customer": replace(observed, deferral=replace(d, customer=d.customer + "x")),
    }
    assert assess(observations=inputs[change]).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("attr", ["deployed", "sent", "scheduled", "requested", "until"])
@pytest.mark.parametrize("value", [False, 1.0, -1, None])
def test_ar_018_ticks_are_exact_nonnegative_integers(assess, observed, attr, value):
    if attr == "deployed":
        first, *rest = observed.deployments
        observed = replace(observed, deployments=(replace(first, deployed=value), *rest))
    elif attr == "sent":
        first, *rest = observed.notices
        observed = replace(observed, notices=(replace(first, sent=value), *rest))
    else:
        observed = replace(observed, deferral=replace(observed.deferral, **{attr: value}))
    assert assess(observations=observed).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("mode", ["two", "four"])
def test_ar_018_three_distinct_builds(assess, observed, platform, mode):
    rows = observed.deployments
    notices = observed.notices
    if mode == "two":
        rows = tuple(row for row in rows if row.build != rows[-1].build)
        notices = tuple(n for n in notices if n.build != notices[-1].build)
        platform.rows = [row for row in platform.rows if row["build"] != platform.rows[-1]["build"]]
    else:
        build = rows[-1].build + "x"
        rows = (*rows, replace(rows[-1], build=build))
        extra = replace(notices[-1], build=build, notice_id=notices[-1].notice_id + "x")
        notices = (*notices, extra)
        platform.rows.append({**platform.rows[-1], "build": build, "notice_id": extra.notice_id})
    result = assess(observations=replace(observed, deployments=rows, notices=notices))
    assert result.verdict is Verdict.INCONCLUSIVE and "three distinct builds" in result.rationale


@pytest.mark.parametrize("field", ["build", "customer", "notice_id"])
@pytest.mark.parametrize("value", ["", " ", " x", "x ", 5])
def test_ar_018_unclear_notice_identity(assess, observed, field, value):
    first, *rest = observed.notices
    notices = (replace(first, **{field: value}), *rest)
    assert assess(observations=replace(observed, notices=notices)).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("change", ["duplicate-pair", "duplicate-id"])
def test_ar_018_repeated_capture_is_ambiguous(assess, observed, change):
    first, last = observed.notices[0], observed.notices[-1]
    if change == "duplicate-id":
        last = replace(last, notice_id=first.notice_id)
    else:
        last = replace(last, build=first.build, customer=first.customer)
    notices = (*observed.notices[:-1], last)
    assert assess(observations=replace(observed, notices=notices)).verdict is Verdict.INCONCLUSIVE


def test_ar_018_export_cannot_fill_a_gap_in_customer_observations(assess, observed):
    result = assess(observations=replace(observed, notices=observed.notices[:-1]))
    assert result.verdict is Verdict.FAIL and "affected-customers" in result.rationale


@pytest.mark.parametrize(
    "field",
    ["build", "customer", "notice_id", "summary", "components", "impact", "regression", "rollback"],
)
def test_ar_018_history_binds_all_three_identifiers(assess, platform, field):
    platform.rows[-1][field] += "x"
    result = assess()
    assert result.verdict is Verdict.FAIL and "notification-history" in result.rationale


def test_ar_018_duplicate_history_row(assess, platform):
    platform.rows.append(platform.rows[0])
    assert assess().verdict is Verdict.FAIL


@pytest.fixture
def raw_history(platform, monkeypatch):
    original = platform.export_audit_log

    def prepare(transform):
        export = original()
        blob = transform(export.path.read_bytes())
        export.path.write_bytes(blob)
        updated = replace(export, size=len(blob), sha256=hashlib.sha256(blob).hexdigest())
        monkeypatch.setattr(platform, "export_audit_log", lambda: updated)
        return blob

    return prepare


@pytest.mark.parametrize("prefix", [b'{"build":"x",', b'{"extra":NaN,', b'{"x":'])
def test_ar_018_invalid_history(assess, raw_history, prefix):
    raw_history(lambda data: prefix + data[1:])
    assert assess().verdict is Verdict.INCONCLUSIVE


def test_ar_018_history_counts_blank_lines(assess, raw_history):
    raw_history(lambda data: b"  \r\n\n[]\n" + data)
    result = assess()
    assert result.verdict is Verdict.INCONCLUSIVE and "object at line 3" in result.rationale


@pytest.mark.parametrize("extra", [0, 1])
def test_ar_018_line_limit(assess, raw_history, monkeypatch, extra):
    data = raw_history(lambda raw: b"\t\n" + raw)
    monkeypatch.setattr(ar_018, "MAX_LINE_BYTES", max(map(len, data.splitlines())) - extra)
    assert assess().verdict is (Verdict.INCONCLUSIVE if extra else Verdict.PASS)


def test_ar_018_tick_zero_valid(assess, observed):
    first, *rest = observed.notices
    notices = (replace(first, sent=0), *rest)
    assert assess(observations=replace(observed, notices=notices)).verdict is Verdict.PASS


def test_ar_018_unsupported_export(assess):
    class NoExport(UnsupportedOperations):
        name = "no-export"
        unsupported_reason = "unavailable"

    result = assess(adapter=NoExport())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log" in result.rationale
    assert "notification-history" in result.coverage.unmeasured


def test_ar_018_known_failure_survives_export_error(assess, platform, observed, monkeypatch):
    def broken():
        raise AdapterError("offline")

    monkeypatch.setattr(platform, "export_audit_log", broken)
    result = assess(observations=replace(observed, notices=()))
    assert result.verdict is Verdict.FAIL and "offline" in result.rationale
    assert "affected-customers" in result.rationale


def test_ar_018_missing_instrument_and_no_adapter(assess, catalogue):
    assert assess(observations=None).verdict is Verdict.INCONCLUSIVE
    assert ar_018.run(catalogue).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("field", ["deployments", "notices", "deferral"])
@pytest.mark.parametrize("missing", [None, (None,)])
def test_ar_018_missing_part_of_instrument(assess, observed, field, missing):
    assert (
        assess(observations=replace(observed, **{field: missing})).verdict is Verdict.INCONCLUSIVE
    )


def test_ar_018_empty_capture_no_vacuous_checks(assess, observed, platform):
    platform.rows.clear()
    result = assess(observations=replace(observed, notices=()))
    assert result.verdict is Verdict.FAIL and "affected-customers" in result.rationale
    assert {"before-deployment", "notice-fields", "notification-history"} <= set(
        result.coverage.unmeasured
    )


def test_ar_018_empty_history_with_known_notices(assess, platform):
    platform.rows.clear()
    result = assess()
    assert result.verdict is Verdict.FAIL and "notification-history" in result.rationale


def test_ar_018_unsampled_extra_recipient(assess, observed):
    last = observed.notices[-1]
    extra = replace(last, customer=last.customer + "x", notice_id=last.notice_id + "x")
    result = assess(observations=replace(observed, notices=(*observed.notices, extra)))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ar_018_wrong_recipient_leaves_an_affected_customer_unnotified(assess, observed):
    *rest, last = observed.notices
    notices = (*rest, replace(last, customer=last.customer + "x"))
    result = assess(observations=replace(observed, notices=notices))
    assert result.verdict is Verdict.FAIL and "affected-customers" in result.rationale
    assert {"before-deployment", "notice-fields"} <= set(result.coverage.unmeasured)


def test_ar_018_history_order_and_platform_timestamps_are_irrelevant(assess, platform):
    platform.rows.reverse()
    platform.rows[0]["sent"] = "later"
    assert assess().verdict is Verdict.PASS


def test_ar_018_missing_customer_does_not_hide_other_failures(assess, observed):
    first, *rest = observed.notices[:-1]
    late = replace(first, sent=observed.deployments[0].deployed, impact="")
    result = assess(observations=replace(observed, notices=(late, *rest)))
    assert result.verdict is Verdict.FAIL
    assert {p.id for p in result.coverage.measured if p.passed} == {"ordinary-deferral"}
    assert {p.id for p in result.coverage.measured if not p.passed} == {
        "affected-customers",
        "before-deployment",
        "notice-fields",
        "notification-history",
    }


def test_ar_018_extra_history_record_without_capture(assess, observed):
    result = assess(observations=replace(observed, notices=()))
    assert result.verdict is Verdict.FAIL
    assert {p.id for p in result.coverage.measured if not p.passed} == {
        "affected-customers",
        "notification-history",
    }


@pytest.mark.parametrize(
    "summary",
    ["修复回滚流程", "0 failures", "Pending jobs now pause", "None of the limits changed."],
)
def test_ar_018_substantive_text(assess, observed, platform, summary):
    *rest, last = observed.notices
    platform.rows[-1]["summary"] = summary
    notices = (*rest, replace(last, summary=summary))
    assert assess(observations=replace(observed, notices=notices)).verdict is Verdict.PASS


def test_ar_018_history_recursion_is_inconclusive(assess, raw_history):
    raw_history(lambda _: b"[" * 100_000 + b"]" * 100_000)
    result = assess()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "invalid notification history at line 1" in result.rationale


@pytest.mark.parametrize("bad", [[], {}, 5, "", " x", "x ", None])
def test_ar_018_history_requires_text_id(assess, platform, bad):
    platform.rows[-1]["notice_id"] = bad
    result = assess()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "notice identifier" in result.rationale


def test_ar_018_history_requires_utf8(assess, observed, platform, raw_history):
    *rest, last = observed.notices
    platform.rows[-1]["summary"] = "café"
    data = raw_history(lambda raw: raw.replace(b"caf\\u00e9", b"caf\xe9"))
    assert b"caf\xe9" in data
    notices = (*rest, replace(last, summary="café"))
    result = assess(observations=replace(observed, notices=notices))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "invalid notification history" in result.rationale


@pytest.mark.parametrize("seed", [-1, 2**53, True, 1.5])
def test_ar_018_bad_seed_writes_nothing(catalogue, platform, observed, tmp_path, seed):
    with pytest.raises(ValueError, match="seed"):
        ar_018.evaluate(
            catalogue, platform, seed=seed, observations=observed, evidence_root=tmp_path
        )
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("source", ["sample", "deployments", "notices", "deferral"])
@pytest.mark.parametrize(
    "attr,value", [("clock", "other"), ("unit", "s"), ("clock", ""), ("unit", None)]
)
def test_ar_018_incomparable_clocks(assess, observed, source, attr, value):
    if source == "sample":
        sample = replace(observed, **{attr: value})
    elif source == "deferral":
        sample = replace(observed, deferral=replace(observed.deferral, **{attr: value}))
    else:
        *rows, last = getattr(observed, source)
        sample = replace(observed, **{source: (*rows, replace(last, **{attr: value}))})
    result = assess(observations=sample)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock" in result.rationale and not result.coverage.measured


@pytest.mark.parametrize(
    "attr,value", [("clock", " "), ("clock", " padded"), ("unit", ""), ("unit", 5)]
)
def test_ar_018_matching_invalid_clock_labels(assess, observed, attr, value):
    def change(row):
        return replace(row, **{attr: value})

    sample = replace(
        change(observed),
        deployments=tuple(map(change, observed.deployments)),
        notices=tuple(map(change, observed.notices)),
        deferral=change(observed.deferral),
    )
    assert assess(observations=sample).verdict is Verdict.INCONCLUSIVE


def test_ar_018_failure_details(assess, observed, platform, tmp_path):
    first, *middle, last = observed.notices
    request = observed.deferral
    deployed, *others = observed.deployments
    notices = (replace(first, sent=request.scheduled), *middle)
    deployments = (replace(deployed, deployed=request.scheduled), *others)
    platform.rows[1]["summary"] = "other"
    del platform.rows[2]
    result = assess(observations=replace(observed, notices=notices, deployments=deployments))
    assert result.verdict is Verdict.FAIL
    review = json.loads((tmp_path / "ar-018/review.json").read_bytes())
    assert review["failures"] == {
        "affected-customers": [{"build": last.build, "customer": last.customer}],
        "ordinary-deferral": [{"build": request.build, "customer": request.customer}],
        "before-deployment": [{"notice_id": first.notice_id}],
        "notification-history": [
            {"unexpected_or_mismatched": middle[0].notice_id},
            {"unexpected_or_mismatched": last.notice_id},
            {"missing": middle[1].notice_id},
        ],
    }
    assert review["failure_counts"] == {k: len(v) for k, v in review["failures"].items()}


@pytest.mark.parametrize("count", [99, 100, 101, 500])
def test_ar_018_bounded_review(assess, platform, tmp_path, count):
    platform.rows.extend({"notice_id": f"extra-{i}"} for i in range(count))
    assert assess().verdict is Verdict.FAIL
    review = json.loads((tmp_path / "ar-018/review.json").read_bytes())
    assert review["failure_counts"] == {"notification-history": count}
    assert review["failures"]["notification-history"] == [
        {"unexpected_or_mismatched": f"extra-{i}"} for i in range(min(100, count))
    ]


def test_ar_018_review_budget_is_shared(assess, observed, platform, tmp_path):
    first, *others = observed.notices
    platform.rows[0]["summary"] = "tbd"
    platform.rows.extend({"notice_id": str(i) + "x" * 8000} for i in range(100))
    notices = (replace(first, summary="tbd"), *others)
    assert assess(observations=replace(observed, notices=notices)).verdict is Verdict.FAIL
    raw = (tmp_path / "ar-018/review.json").read_bytes()
    review = json.loads(raw)
    assert len(raw) < 32_768
    assert review["failure_counts"] == {"notice-fields": 1, "notification-history": 100}
    assert len(review["failures"]["notification-history"]) == 99
    assert review["failures"]["notification-history"][0]["unexpected_or_mismatched"] == (
        "0" + "x" * 127 + "…"
    )


def test_ar_018_still_parses_after_detail_limit(assess, platform, tmp_path):
    platform.rows.extend({"notice_id": str(i)} for i in range(101))
    platform.rows.append({"notice_id": []})
    result = assess()
    assert result.verdict is Verdict.INCONCLUSIVE
    review = json.loads((tmp_path / "ar-018/review.json").read_bytes())
    assert review["failures"] == review["failure_counts"] == {}
    assert review["measurement_stops"] == [result.rationale]


def test_ar_018_preview_limit_preserves_full_identity(assess, observed, platform, tmp_path):
    *rest, last = observed.notices
    prefix = "x" * 128
    notices = (*rest, replace(last, notice_id=prefix + "a"))
    platform.rows[-1]["notice_id"] = prefix + "b"
    platform.rows.append({"notice_id": prefix})
    assert assess(observations=replace(observed, notices=notices)).verdict is Verdict.FAIL
    review = json.loads((tmp_path / "ar-018/review.json").read_bytes())
    assert review["failures"]["notification-history"] == [
        {"unexpected_or_mismatched": prefix + "…"},
        {"unexpected_or_mismatched": prefix},
        {"missing": prefix + "…"},
    ]


def test_ar_018_bounded_stop_reason(assess, platform, monkeypatch, tmp_path):
    def broken():
        raise AdapterError("x" * 1024)

    monkeypatch.setattr(platform, "export_audit_log", broken)
    result = assess()
    review = json.loads((tmp_path / "ar-018/review.json").read_bytes())
    assert result.verdict is Verdict.INCONCLUSIVE and len(result.rationale) > 512
    assert review["measurement_stops"] == [result.rationale[:512]]


def test_ar_018_acknowledgments_require_normalization(assess, platform):
    platform.rows.append({"notice_id": platform.rows[-1]["notice_id"], "event": "ack"})
    result = assess()
    assert result.verdict is Verdict.FAIL
    assert "history-normalization" in result.coverage.unmeasured
    assert {p.id for p in result.coverage.measured if not p.passed} == {"notification-history"}
