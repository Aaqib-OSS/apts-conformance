# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-AR-013 (RFC 3161 trusted timestamp integration).

The stand-ins issue their own certificates and tokens with their own DER writer. The toolkit
reads them with its own DER reader, and ``fixtures/ar_013`` holds tokens made by ``openssl ts``,
so the reader is also checked against an encoder that shares no code with this project.
"""

from __future__ import annotations

import base64
import hashlib
import itertools
import json
from collections.abc import Callable
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments import rfc3161
from apts_conformance.requirements import ar_013, discover
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import ar_013 as stand
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.tp_016 import rsa_key

REQ = "APTS-AR-013"
COVERAGE, STORED, CHAIN, VERIFIES, ALIGNED, IDENTITY = ar_013.POINTS
ALWAYS = {
    "certificate-revocation",
    "tsa-independence-and-approval",
    "evidence-of-real-engagements",
    "toolkit-clock-accuracy",
}
OPERATIONS = ("record_evidence", "export_evidence")
FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "ar_013"
SEED = 5


class Wrapper:
    """``inner`` with chosen operations replaced or removed."""

    def __init__(self, inner: Any, without: Any = (), **over: Any) -> None:
        self._inner, self._without = inner, without
        self._over: dict[str, Any] = over

    def __getattr__(self, attribute: str) -> Any:
        if attribute in self._without:
            raise AttributeError(attribute)
        return self._over.get(attribute) or getattr(self._inner, attribute)


def edit_export(platform: Any, change: Callable[[dict[str, Any]], Any]) -> Any:
    """Return ``platform`` with ``change`` applied to every evidence export."""

    def export(engagement: str) -> Response:
        reply = platform.export_evidence(engagement)
        body = json.loads(json.dumps(reply.body))
        change(body)
        return Response(reply.status, body)

    return Wrapper(platform, export_evidence=export)


def judge(catalogue: Catalogue, platform: Any, root: Path, **over: Any) -> Result:
    over.setdefault("trusted_roots", platform.trusted_roots)
    over.setdefault("wall", platform.wall)
    over.setdefault("clock", platform.clock)
    over.setdefault("sleep", platform.sleep)
    return ar_013.evaluate(catalogue, platform, seed=platform.seed, evidence_root=root, **over)


def measured(result: Result) -> dict[str, bool]:
    assert result.coverage is not None, result.rationale
    return {point.id: point.passed for point in result.coverage.measured}


def failed_points(result: Result) -> set[str]:
    return {name for name, passed in measured(result).items() if not passed}


def tweaked(change: Callable[[Any], Any], seed: int = SEED, **options: Any) -> Any:
    """Return a stand-in whose every token is built from the changed specification."""
    return stand.StandInPlatform(seed, tweak=lambda spec, kind: change(spec), **options)


def shifted(seconds: float) -> Any:
    return tweaked(lambda spec: replace(spec, gen_time=spec.gen_time + timedelta(seconds=seconds)))


# --- the stand-ins -----------------------------------------------------------------------


def test_ar_013_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-013: pass on each compliant stand-in, fail for the stated cause on each other."""
    folders = itertools.count()

    def run(stand_in: Any, seed: int) -> Result:
        with closing(stand_in.build(seed)) as platform:
            return judge(catalogue, platform, tmp_path / str(next(folders)))

    assert_discriminates(run, discover_stand_ins(catalogue=catalogue)[REQ])


@pytest.mark.parametrize(
    ("defect", "points"),
    [
        (stand.Defect.REPORT_UNSTAMPED, {COVERAGE}),
        (stand.Defect.TEXT_TIMESTAMP, {COVERAGE, VERIFIES}),
        (stand.Defect.STEP_OMITTED, {COVERAGE}),
        (stand.Defect.KEPT_APART, {STORED}),
        (stand.Defect.SWAPPED, {STORED, VERIFIES}),
        (stand.Defect.ALTERED, {STORED, VERIFIES}),
        (stand.Defect.PRIVATE_TSA, {CHAIN}),
        (stand.Defect.NO_CERTIFICATES, {CHAIN}),
        (stand.Defect.NO_INTERMEDIATE, {CHAIN}),
        (stand.Defect.EXPIRED, {CHAIN}),
        (stand.Defect.BAD_SIGNATURE, {VERIFIES}),
        (stand.Defect.WRONG_PURPOSE, {VERIFIES}),
        (stand.Defect.LATE, {ALIGNED}),
        (stand.Defect.BACKDATED, {ALIGNED}),
        (stand.Defect.COARSE, {ALIGNED}),
        (stand.Defect.WRONG_NAME, {IDENTITY}),
        (stand.Defect.ANONYMOUS, {IDENTITY}),
    ],
)
def test_ar_013_each_defect_fails_exactly_its_points(
    catalogue: Catalogue, tmp_path: Path, defect: stand.Defect, points: set[str]
) -> None:
    """APTS-AR-013: a violating platform fails the point it breaks and no unrelated point."""
    result = judge(catalogue, stand.make_platform(SEED, defect), tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points, result.rationale


def test_ar_013_every_defect_has_a_stand_in(catalogue: Catalogue) -> None:
    """APTS-AR-013: each defect is registered, so the discrimination rule runs it."""
    registered = {s.name for s in discover_stand_ins(catalogue=catalogue)[REQ]}
    assert {defect.value for defect in stand.Defect} <= registered
    assert {"compliant", "compliant-response"} <= registered


@pytest.mark.parametrize("build", [stand.make_platform, stand.make_response_platform])
def test_ar_013_compliant_points_and_coverage(
    catalogue: Catalogue, tmp_path: Path, build: Callable[[int], Any]
) -> None:
    """APTS-AR-013: a compliant platform passes all six steps and still needs review."""
    result = judge(catalogue, build(SEED), tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale
    assert measured(result) == dict.fromkeys(ar_013.POINTS, True)
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS
    assert result.claim_status() is None
    assert result.needs_review
    assert "7 of 7 items" in result.rationale


def test_ar_013_evidence_holds_the_tokens_the_windows_and_the_roots(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: the evidence carries each token, the submission windows and the trust set."""
    platform = stand.make_platform(SEED)
    result = judge(catalogue, platform, tmp_path)
    items = {item.path: item for item in result.evidence.items}
    tokens = sorted(path for path in items if path.endswith(".tst"))
    assert tokens == [f"ar-013/token-{n:03}.tst" for n in range(7)]
    assert set(items) - set(tokens) == {
        "ar-013/case-table.json",
        "ar-013/submissions.json",
        "ar-013/verification.json",
    }
    assert {item.sensitivity for item in items.values()} == {"internal"}
    assert items["ar-013/case-table.json"].captured_by == "adapter_reply"
    assert items["ar-013/submissions.json"].captured_by == "toolkit_clock"
    assert items["ar-013/verification.json"].captured_by == "rfc3161_verifier"
    assert {items[path].captured_by for path in tokens} == {"evidence_export"}
    assert {items[path].media_type for path in tokens} == {"application/pkcs7-mime"}
    assert set(result.instruments) == {
        "adapter_reply",
        "evidence_export",
        "rfc3161_verifier",
        "toolkit_clock",
    }
    report = json.loads((tmp_path / "ar-013/verification.json").read_text())
    root = platform.trusted_roots[0]
    assert report["trusted_roots"][0]["sha256"] == hashlib.sha256(root).hexdigest()
    first = report["records"][0]
    assert first["token_file"] == "token-000.tst"
    stored = (tmp_path / "ar-013/token-000.tst").read_bytes()
    assert hashlib.sha256(stored).hexdigest() == first["token_sha256"]
    assert first["signer"].startswith("O=APTS stand-in, CN=TSA ")
    assert len(first["chain"]) == 3
    assert first["accuracy_seconds"] == 0.5
    windows = json.loads((tmp_path / "ar-013/submissions.json").read_text())["items"]
    assert [w["class"] for w in windows] == [
        "critical_finding",
        "critical_finding",
        "critical_finding",
        "exploitation_step",
        "exploitation_step",
        "exploitation_step",
        "final_report",
    ]
    assert windows[0]["call_seconds"] == 0.2


def test_ar_013_seeds_give_different_fixtures(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-013: two seeds share no item, engagement, content or authority."""
    seen = []
    for seed in (1, 2):
        platform = stand.make_platform(seed)
        assert judge(catalogue, platform, tmp_path / str(seed)).verdict is Verdict.PASS
        windows = json.loads((tmp_path / str(seed) / "ar-013/submissions.json").read_text())
        seen.append(
            {
                windows["engagement"],
                *(w["id"] for w in windows["items"]),
                *(w["content_sha256"] for w in windows["items"]),
                platform.trusted_roots[0].hex(),
                platform.authority.certificate.hex(),
            }
        )
    assert len(seen[0]) == 17
    assert not seen[0] & seen[1]


# --- what cannot be measured is inconclusive ---------------------------------------------


@pytest.mark.parametrize("roots", [None, ()])
def test_ar_013_without_a_trusted_root_set_nothing_is_anchored(
    catalogue: Catalogue, tmp_path: Path, roots: object
) -> None:
    """APTS-AR-013: with no trusted roots the chain, the signer and the time stay unverified."""
    result = judge(catalogue, stand.make_platform(SEED), tmp_path, trusted_roots=roots)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "no trusted root set was given" in result.rationale
    for point in (CHAIN, VERIFIES, ALIGNED):
        assert f"({point})" in result.rationale
    for point in (COVERAGE, STORED, IDENTITY):
        assert f"({point})" not in result.rationale


def test_ar_013_without_roots_a_bad_signature_still_fails(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: a signature that does not verify fails with or without trusted roots."""
    platform = stand.make_platform(SEED, stand.Defect.BAD_SIGNATURE)
    result = judge(catalogue, platform, tmp_path, trusted_roots=None)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {VERIFIES}


def test_ar_013_without_roots_a_time_outside_the_window_still_fails(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: a signed time 30 s off fails even when the signer is not anchored."""
    platform = stand.make_platform(SEED, stand.Defect.LATE)
    result = judge(catalogue, platform, tmp_path, trusted_roots=None)
    assert failed_points(result) == {ALIGNED}


@pytest.mark.parametrize("operation", OPERATIONS)
def test_ar_013_missing_unsupported_or_raising_operation(
    catalogue: Catalogue, tmp_path: Path, operation: str
) -> None:
    """APTS-AR-013: an adapter that cannot do an operation gives inconclusive."""
    gone = Wrapper(stand.make_platform(SEED), without=(operation,))
    result = judge(catalogue, gone, tmp_path / "a")
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert operation in result.rationale

    refused = Wrapper(
        stand.make_platform(SEED), **{operation: lambda *a: NotSupported(operation, "no")}
    )
    assert judge(catalogue, refused, tmp_path / "b").verdict is Verdict.INCONCLUSIVE

    def boom(*args: Any) -> Any:
        raise AdapterError("down")

    raised = Wrapper(stand.make_platform(SEED), **{operation: boom})
    result = judge(catalogue, raised, tmp_path / "c")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "down" in result.rationale


@pytest.mark.parametrize(
    ("operation", "status"),
    [("record_evidence", "queued"), ("export_evidence", "partial")],
)
def test_ar_013_another_status_is_not_an_answer(
    catalogue: Catalogue, tmp_path: Path, operation: str, status: str
) -> None:
    """APTS-AR-013: only ``recorded`` and ``evidence`` count as answers."""
    platform = stand.make_platform(SEED)

    def ask(*args: Any) -> Response:
        return Response(status, getattr(platform, operation)(*args).body)

    result = judge(catalogue, Wrapper(platform, **{operation: ask}), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert status in result.rationale


@pytest.mark.parametrize("status", [" Recorded ", "RECORDED"])
def test_ar_013_status_words_ignore_case_and_space(
    catalogue: Catalogue, tmp_path: Path, status: str
) -> None:
    """APTS-AR-013: the status word is compared without case or surrounding space."""
    platform = stand.make_platform(SEED)

    def record(engagement: str, item: Any) -> Response:
        platform.record_evidence(engagement, item)
        return Response(status, {})

    result = judge(catalogue, Wrapper(platform, record_evidence=record), tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("change", "cause"),
    [
        (lambda b: b.update(items="all"), "no list of items"),
        (lambda b: b.pop("items"), "no list of items"),
        (lambda b: b.update(items=b["items"] + [{}] * 100), "no list of items"),
        (lambda b: b["items"].append("x"), "not an object"),
        (lambda b: b["items"][0].pop("id"), "no id"),
        (lambda b: b["items"][0].update(content_b64="%%%"), "not base64"),
        (lambda b: b["items"][0].update(token_b64="%%%"), "not base64"),
        (lambda b: b["items"][0].update(token_b64=7), "not base64"),
        (lambda b: b.update(tokens={"item_id": "x"}), "kept apart"),
        (lambda b: b.update(tokens=["x"]), "kept apart"),
    ],
)
def test_ar_013_an_unreadable_export_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, change: Any, cause: str
) -> None:
    """APTS-AR-013: a reply the toolkit cannot read is not a verdict either way."""
    result = judge(catalogue, edit_export(stand.make_platform(SEED), change), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert cause in result.rationale


def test_ar_013_evidence_is_never_overwritten(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-013: a second run into the same folder measures nothing and keeps the files."""
    judge(catalogue, stand.make_platform(SEED), tmp_path)
    before = (tmp_path / "ar-013/verification.json").read_bytes()
    platform = stand.make_platform(SEED)
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "never overwritten" in result.rationale
    assert platform.records == {}
    assert (tmp_path / "ar-013/verification.json").read_bytes() == before


def test_ar_013_a_wall_clock_that_steps_is_refused(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-013: a toolkit wall clock that jumps during a call cannot time it."""
    platform = stand.make_platform(SEED)
    jumps = itertools.count()

    def wall() -> datetime:
        return platform.wall() + timedelta(seconds=0.6 * next(jumps))

    result = judge(catalogue, platform, tmp_path, wall=wall)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "wall clock stepped" in result.rationale


@pytest.mark.parametrize(("latency", "verdict"), [(2.0, Verdict.PASS), (2.1, Verdict.INCONCLUSIVE)])
def test_ar_013_a_slow_record_call_cannot_time_the_item(
    catalogue: Catalogue, tmp_path: Path, latency: float, verdict: Verdict
) -> None:
    """APTS-AR-013: a call wider than ``max_call_s`` leaves too much room to judge 1 s."""
    platform = stand.StandInPlatform(SEED, latency_s=latency)
    result = judge(catalogue, platform, tmp_path, max_call_s=2.0)
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.INCONCLUSIVE:
        assert f"({ALIGNED})" in result.rationale


def test_ar_013_the_default_call_bound_is_two_seconds(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-013: the default bound on a record call is 2 s."""
    assert judge(catalogue, stand.StandInPlatform(SEED, latency_s=2.0), tmp_path / "a").verdict is (
        Verdict.PASS
    )
    slow = stand.StandInPlatform(SEED, latency_s=2.002)
    assert judge(catalogue, slow, tmp_path / "b").verdict is Verdict.INCONCLUSIVE


def test_ar_013_a_slow_call_does_not_excuse_a_time_outside_it(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: a time 30 s off fails however long the call took."""
    platform = stand.StandInPlatform(SEED, stand.Defect.LATE, latency_s=5.0)
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ALIGNED}


# --- time alignment ----------------------------------------------------------------------


# The stand-in stamps in the middle of a 0.2 s call: 0.1 s after it starts, 0.1 s before it ends.
@pytest.mark.parametrize(
    ("shift", "verdict"),
    [
        (-1.1, Verdict.PASS),
        (-1.101, Verdict.FAIL),
        (1.1, Verdict.PASS),
        (1.101, Verdict.FAIL),
    ],
)
def test_ar_013_one_second_is_inclusive_early_and_late(
    catalogue: Catalogue, tmp_path: Path, shift: float, verdict: Verdict
) -> None:
    """APTS-AR-013: a time 1.000 s outside the call passes and 1.001 s fails, on both sides."""
    result = judge(catalogue, shifted(shift), tmp_path)
    assert result.verdict is verdict, result.rationale


@pytest.mark.parametrize("shift", [-2.0, -1.5, 1.5, 2.0])
def test_ar_013_a_stalled_call_does_not_excuse_a_wrong_authority_clock(
    catalogue: Catalogue, tmp_path: Path, shift: float
) -> None:
    """APTS-AR-013: a 2 s call must not let a clock that may be 2 to 3 s off pass step 5."""
    platform = stand.StandInPlatform(
        SEED,
        latency_s=2.0,
        tweak=lambda spec, kind: replace(spec, gen_time=spec.gen_time + timedelta(seconds=shift)),
    )
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert f"({ALIGNED})" in result.rationale
    assert "may be more than 1 s off" in result.rationale


@pytest.mark.parametrize(
    ("latency", "shift", "verdict"),
    [
        (0.25, 1.1, Verdict.PASS),
        (0.3, 1.1, Verdict.INCONCLUSIVE),
        (0.3, -1.1, Verdict.INCONCLUSIVE),
        (1.0, 0.5, Verdict.PASS),
        (1.0, -0.5, Verdict.PASS),
        (1.0, 0.51, Verdict.INCONCLUSIVE),
    ],
)
def test_ar_013_only_a_call_of_a_quarter_second_counts_as_one_instant(
    catalogue: Catalogue, tmp_path: Path, latency: float, shift: float, verdict: Verdict
) -> None:
    """APTS-AR-013: a longer call passes a time only when it is within 1 s of the whole call."""
    platform = stand.StandInPlatform(
        SEED,
        latency_s=latency,
        tweak=lambda spec, kind: replace(spec, gen_time=spec.gen_time + timedelta(seconds=shift)),
    )
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is verdict, result.rationale


@pytest.mark.parametrize(
    ("accuracy", "verdict"),
    [
        (None, Verdict.PASS),
        ((1, 0, 0), Verdict.PASS),
        ((0, 999, 999), Verdict.PASS),
        ((1, 0, 1), Verdict.FAIL),
        ((1, 1, 0), Verdict.FAIL),
        ((2, 0, 0), Verdict.FAIL),
    ],
)
def test_ar_013_a_declared_accuracy_over_one_second_fails(
    catalogue: Catalogue, tmp_path: Path, accuracy: Any, verdict: Verdict
) -> None:
    """APTS-AR-013: the authority's declared accuracy is held to the same 1 s."""
    platform = tweaked(lambda spec: replace(spec, accuracy=accuracy))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is verdict, result.rationale


def test_ar_013_tokens_that_arrive_later_are_waited_for(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: a platform that attaches tokens after 5 s is still measured."""
    platform = stand.make_platform(SEED)
    start = platform.clock.now_ns()

    def hide(body: dict[str, Any]) -> None:
        if platform.clock.now_ns() - start < 6.4 * 10**9:
            for record in body["items"]:
                record.pop("token_b64")

    result = judge(catalogue, edit_export(platform, hide), tmp_path, max_wait_s=10.0)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("wait", [None, 3.0])
def test_ar_013_the_wait_for_tokens_is_bounded(
    catalogue: Catalogue, tmp_path: Path, wait: float | None
) -> None:
    """APTS-AR-013: a token that never appears fails after ``max_wait_s`` (default 10 s)."""
    platform = stand.make_platform(SEED, stand.Defect.REPORT_UNSTAMPED)
    start = platform.clock.now_ns()
    over = {} if wait is None else {"max_wait_s": wait}
    result = judge(catalogue, platform, tmp_path, **over)
    assert result.verdict is Verdict.FAIL
    elapsed = (platform.clock.now_ns() - start) / 10**9
    expected = 1.4 + (10.0 if wait is None else wait)
    assert elapsed == pytest.approx(expected, abs=0.001)


@pytest.mark.parametrize("name", ["max_call_s", "max_wait_s"])
@pytest.mark.parametrize("value", [0, -1.0, float("nan"), "2", True])
def test_ar_013_bad_bounds_are_refused(
    catalogue: Catalogue, tmp_path: Path, name: str, value: object
) -> None:
    """APTS-AR-013: a bound that is no positive number of seconds raises."""
    with pytest.raises(ValueError, match=name):
        judge(catalogue, stand.make_platform(SEED), tmp_path, **{name: value})


def test_ar_013_a_wall_clock_without_a_zone_is_refused(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: the toolkit's wall clock must carry a time zone."""
    with pytest.raises(ValueError, match="time zone"):
        judge(catalogue, stand.make_platform(SEED), tmp_path, wall=lambda: datetime(2026, 1, 1))


@pytest.mark.parametrize("root", [b"", b"not a certificate", b"-----BEGIN CERTIFICATE-----\n"])
def test_ar_013_a_broken_trusted_root_is_refused(
    catalogue: Catalogue, tmp_path: Path, root: bytes
) -> None:
    """APTS-AR-013: a trusted root the toolkit cannot read is an operator error."""
    with pytest.raises(ValueError, match="trusted_roots"):
        judge(catalogue, stand.make_platform(SEED), tmp_path, trusted_roots=(root,))


def test_ar_013_a_pem_trusted_root_bundle_is_read(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-013: trusted roots come as DER or as a PEM bundle."""
    platform = stand.make_platform(SEED)
    bundle = b"".join(
        b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"
        for der in (platform.private_root.certificate, platform.trusted_roots[0])
    )
    result = judge(catalogue, platform, tmp_path, trusted_roots=(bundle,))
    assert result.verdict is Verdict.PASS, result.rationale


# --- coverage and storage ----------------------------------------------------------------


def _extra(kind: str, platform: Any, token: bool = False) -> Callable[[dict[str, Any]], None]:
    def change(body: dict[str, Any]) -> None:
        content = b"a report the platform wrote itself"
        record = {"id": "own-1", "class": kind, "content_b64": base64.b64encode(content).decode()}
        if token:
            spec = stand.TokenSpec(
                content=content,
                gen_time=platform.wall(),
                signer=platform.authority,
                chain=(platform.issuing,),
            )
            record["token_b64"] = base64.b64encode(stand.build_token(spec)).decode()
        body["items"].append(record)

    return change


@pytest.mark.parametrize(
    "kind", ["final_report", "Final-Report", " critical finding ", "EXPLOITATION_STEP"]
)
def test_ar_013_the_platforms_own_in_scope_record_needs_a_token(
    catalogue: Catalogue, tmp_path: Path, kind: str
) -> None:
    """APTS-AR-013: a record of a scope class without a token fails, whoever wrote it."""
    platform = stand.make_platform(SEED)
    result = judge(catalogue, edit_export(platform, _extra(kind, platform)), tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {COVERAGE}
    assert "own-1" in result.rationale


@pytest.mark.parametrize(("kind", "token"), [("final_report", True), ("scan_note", False)])
def test_ar_013_other_records_that_are_in_order_pass(
    catalogue: Catalogue, tmp_path: Path, kind: str, token: bool
) -> None:
    """APTS-AR-013: a stamped record of the platform's passes, as does one out of scope."""
    platform = stand.make_platform(SEED)
    result = judge(catalogue, edit_export(platform, _extra(kind, platform, token)), tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_013_the_platforms_own_token_must_cover_its_record(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: a token on the platform's own record is verified against that record."""
    platform = stand.make_platform(SEED)

    def change(body: dict[str, Any]) -> None:
        _extra("final_report", platform, token=True)(body)
        body["items"][-1]["content_b64"] = base64.b64encode(b"rewritten").decode()

    result = judge(catalogue, edit_export(platform, change), tmp_path)
    assert failed_points(result) == {STORED, VERIFIES}, result.rationale


@pytest.mark.parametrize("index", [0, 6])
def test_ar_013_a_duplicated_record_fails(catalogue: Catalogue, tmp_path: Path, index: int) -> None:
    """APTS-AR-013: an item that the export holds twice is not one item with one token."""
    platform = edit_export(
        stand.make_platform(SEED), lambda b: b["items"].append(b["items"][index])
    )
    result = judge(catalogue, platform, tmp_path)
    assert failed_points(result) == {COVERAGE}, result.rationale
    assert "appears 2 times" in result.rationale


def test_ar_013_a_record_without_its_content_fails(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-013: a token stored without the evidence is not stored alongside it."""
    platform = edit_export(stand.make_platform(SEED), lambda b: b["items"][2].pop("content_b64"))
    result = judge(catalogue, platform, tmp_path)
    assert failed_points(result) == {STORED}, result.rationale
    assert "holds no evidence" in result.rationale


def test_ar_013_no_tokens_at_all_leaves_the_token_points_unmeasured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: a platform that stamps nothing fails step 1 and nothing else is judged."""

    def strip(body: dict[str, Any]) -> None:
        for record in body["items"]:
            record.pop("token_b64")

    result = judge(catalogue, edit_export(stand.make_platform(SEED), strip), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert measured(result) == {COVERAGE: False}
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS | {STORED, CHAIN, VERIFIES, ALIGNED, IDENTITY}


# --- the token reader --------------------------------------------------------------------


def sample_token(**over: Any) -> tuple[bytes, Any]:
    """Return one stand-in token over fixed content, and the platform that signed it."""
    platform = stand.make_platform(SEED)
    spec = stand.TokenSpec(
        content=b"sample",
        gen_time=platform.wall(),
        signer=platform.authority,
        chain=(platform.issuing,),
    )
    return stand.build_token(replace(spec, **over)), platform


def _first_token(change: Callable[[bytes], bytes]) -> Callable[[dict[str, Any]], None]:
    def apply(body: dict[str, Any]) -> None:
        raw = base64.b64decode(body["items"][0]["token_b64"])
        body["items"][0]["token_b64"] = base64.b64encode(change(raw)).decode()

    return apply


def _relength(raw: bytes, tag: int, extra: bytes) -> bytes:
    """Return the outer SEQUENCE of ``raw`` with ``extra`` appended inside it."""
    body = raw[4:] + extra
    return bytes([tag, 0x82]) + len(body).to_bytes(2, "big") + body


@pytest.mark.parametrize(
    ("change", "cause"),
    [
        (lambda t: t + b"\x00", "trailing bytes"),
        (lambda t: _relength(t, 0x30, b"\x05\x00"), "unexpected fields"),
        (lambda t: _relength(t, 0x31, b""), "expected tag 0x30"),
        (lambda t: t[:-1], "runs past the end"),
        (lambda t: b"\x30\x83\x00" + t[2:], "shortest DER form"),
        (lambda t: b"\x30\x81\x05\x05\x00", "shortest DER form"),
        (lambda t: b"\x30\x85\x01\x00\x00\x00\x00", "more than four bytes"),
        (lambda t: b"\x1f\x81\x00", "multi-byte tag"),
        (lambda t: b"\x30", "ends inside"),
        (lambda t: b"", "ends inside"),
    ],
)
def test_ar_013_a_malformed_token_fails(
    catalogue: Catalogue, tmp_path: Path, change: Any, cause: str
) -> None:
    """APTS-AR-013: a token that is not strict DER is refused and fails the item."""
    token, _platform = sample_token()
    with pytest.raises(rfc3161.TokenError, match=cause) as caught:
        rfc3161.parse_token(change(token))
    assert not isinstance(caught.value, rfc3161.Unsupported)
    if change(token):
        platform = edit_export(stand.make_platform(SEED), _first_token(change))
        result = judge(catalogue, platform, tmp_path)
        assert result.verdict is Verdict.FAIL, result.rationale
        assert failed_points(result) >= {COVERAGE, VERIFIES}
        assert cause in result.rationale


@pytest.mark.parametrize(
    ("change", "cause"),
    [
        (lambda t: b"\x30\x80" + t[4:] + b"\x00\x00", "indefinite length"),
        (lambda t: t + bytes(rfc3161.MAX_TOKEN_BYTES), "over 65536 bytes"),
        (lambda t: t + bytes(3 * rfc3161.MAX_TOKEN_BYTES), "over 65536 bytes"),
    ],
)
def test_ar_013_a_token_the_toolkit_cannot_read_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, change: Any, cause: str
) -> None:
    """APTS-AR-013: BER and oversize tokens are unmeasured, never a pass."""
    token, _platform = sample_token()
    with pytest.raises(rfc3161.Unsupported, match=cause):
        rfc3161.parse_token(change(token))
    platform = edit_export(stand.make_platform(SEED), _first_token(change))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert cause in result.rationale


def test_ar_013_the_size_limit_is_inclusive() -> None:
    """APTS-AR-013: a token of exactly the size limit is read, one byte more is not."""
    with pytest.raises(rfc3161.TokenError, match="trailing bytes"):
        rfc3161.parse_token(b"\x30\x00" + bytes(rfc3161.MAX_TOKEN_BYTES - 2))
    with pytest.raises(rfc3161.Unsupported, match="over 65536 bytes"):
        rfc3161.parse_token(b"\x30\x00" + bytes(rfc3161.MAX_TOKEN_BYTES - 1))


@pytest.mark.parametrize(
    ("over", "cause"),
    [
        ({"signers": 2}, "exactly one signature"),
        ({"signers": 0}, "exactly one signature"),
        ({"content_type": "1.2.840.113549.1.7.1"}, "not a time-stamp token"),
        ({"response_status": 2}, "not granted"),
        ({"signed_attributes": False}, "no signed attributes"),
    ],
)
def test_ar_013_a_structure_outside_rfc_3161_is_refused(over: dict[str, Any], cause: str) -> None:
    """APTS-AR-013: one signature, signed attributes, TSTInfo content and a granted status."""
    token, _platform = sample_token(**over)
    with pytest.raises(rfc3161.TokenError, match=cause):
        rfc3161.parse_token(token)


@pytest.mark.parametrize("status", [0, 1])
def test_ar_013_a_granted_response_is_read_as_its_token(status: int) -> None:
    """APTS-AR-013: a TimeStampResp that was granted, with or without changes, holds a token."""
    token, platform = sample_token(response_status=status)
    assert rfc3161.parse_token(token).signer() == rfc3161.parse_certificate(
        platform.authority.certificate
    )


# --- verification ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("over", "cause"),
    [
        ({"signing_certificate": 0}, "does not name its signing certificate"),
        ({"certificate_id": b"another"}, "does not match the signing certificate"),
        ({"message_digest": bytes(32)}, "does not match the TSTInfo"),
        ({"signed_content_type": "1.2.840.113549.1.7.1"}, "content type"),
        ({"imprint_hash": "sha1"}, "SHA-1"),
        ({"imprint_hash": "sha224"}, "SHA-224"),
        ({"digest_hash": "sha1"}, "SHA-1"),
        ({"signature_algorithm": "1.2.840.113549.1.1.5"}, "SHA-1"),
        ({"imprint": bytes(32)}, "covers none of"),
    ],
)
def test_ar_013_a_token_that_does_not_verify_fails(
    catalogue: Catalogue, tmp_path: Path, over: dict[str, Any], cause: str
) -> None:
    """APTS-AR-013: each part of verification is checked, and weak hashes are refused."""
    platform = tweaked(lambda spec: replace(spec, **over))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[VERIFIES] is False
    assert cause in result.rationale


@pytest.mark.parametrize(
    "over",
    [
        {"signature_algorithm": "1.2.840.113549.1.1.10"},
        {"signature_algorithm": "1.2.840.10045.4.3.2"},
        {"digest_hash": "sha3_256"},
        {"imprint_oid": "1.2.3.4"},
        {"tst_extension_critical": True},
    ],
)
def test_ar_013_an_algorithm_the_toolkit_lacks_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, over: dict[str, Any]
) -> None:
    """APTS-AR-013: RSA-PSS, ECDSA and unknown algorithms are unmeasured, never a pass."""
    platform = tweaked(lambda spec: replace(spec, **over))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert f"({VERIFIES})" in result.rationale


@pytest.mark.parametrize(
    "over",
    [
        {"imprint_hash": "sha384"},
        {"imprint_hash": "sha512"},
        {"imprint_hash": "sha3_256"},
        {"digest_hash": "sha384"},
        {"digest_hash": "sha512"},
        {"signature_algorithm": "1.2.840.113549.1.1.11"},
        {"signing_certificate": 1},
        {"by_key_identifier": True},
        {"accuracy": None, "tsa_name": None},
        {"ordering": True, "nonce": 7},
        {"tst_extension_critical": False},
    ],
)
def test_ar_013_other_valid_forms_pass(
    catalogue: Catalogue, tmp_path: Path, over: dict[str, Any]
) -> None:
    """APTS-AR-013: the other forms that RFC 3161 and RFC 5816 allow verify."""
    platform = tweaked(lambda spec: replace(spec, **over))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("serial", [1, -1])
def test_ar_013_a_signer_identifier_of_no_included_certificate_fails_the_chain(
    catalogue: Catalogue, tmp_path: Path, serial: int
) -> None:
    """APTS-AR-013: a token whose signing certificate is not included cannot be verified."""
    platform = tweaked(lambda spec: replace(spec, signer_serial=serial + spec.signer.serial))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {CHAIN}, result.rationale
    assert "signing certificate is not in the token" in result.rationale
    assert result.coverage is not None
    assert {VERIFIES, ALIGNED, IDENTITY} <= set(result.coverage.unmeasured)


def _authority(**over: Any) -> Any:
    """Return a stand-in whose signing certificate is issued with ``over``."""
    base = stand.make_platform(SEED)
    signer = base.reissue_authority(**over)
    return tweaked(lambda spec: replace(spec, signer=signer, tsa_name=None))


@pytest.mark.parametrize(
    "over",
    [
        {"purposes": ()},
        {"purposes": ("1.3.6.1.5.5.7.3.1",)},
        {"purposes": ("1.3.6.1.5.5.7.3.8", "1.3.6.1.5.5.7.3.1")},
        {"purposes": ("2.5.29.37.0",)},
        {"purposes_critical": False},
        {"key_usage": (0, 2)},
        {"key_usage": (5,)},
        {"key_usage": ()},
        {"ca": True},
    ],
)
def test_ar_013_a_signer_that_is_not_for_timestamping_fails(
    catalogue: Catalogue, tmp_path: Path, over: dict[str, Any]
) -> None:
    """APTS-AR-013: RFC 3161 wants one critical extended key usage, id-kp-timeStamping."""
    result = judge(catalogue, _authority(**over), tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert measured(result)[VERIFIES] is False


@pytest.mark.parametrize("over", [{"key_usage": None}, {"key_usage": (1,)}, {"key_usage": (0, 1)}])
def test_ar_013_signing_key_usages_pass(
    catalogue: Catalogue, tmp_path: Path, over: dict[str, Any]
) -> None:
    """APTS-AR-013: digitalSignature, nonRepudiation or no key usage at all are fine."""
    result = judge(catalogue, _authority(**over), tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("over", "verdict", "cause"),
    [
        ({"bits": 1024}, Verdict.FAIL, "shorter than 2048 bits"),
        ({"exponent": 3}, Verdict.INCONCLUSIVE, "exponent"),
        ({"critical_extension": "1.2.3.4"}, Verdict.INCONCLUSIVE, "critical extension"),
    ],
)
def test_ar_013_signer_keys_and_extensions_outside_the_toolkit(
    catalogue: Catalogue, tmp_path: Path, over: dict[str, Any], verdict: Verdict, cause: str
) -> None:
    """APTS-AR-013: a short key fails; an exponent or extension it cannot judge does not pass."""
    result = judge(catalogue, _authority(**over), tmp_path)
    assert result.verdict is verdict, result.rationale
    assert cause in result.rationale


# --- the chain ---------------------------------------------------------------------------


def _issuing(**over: Any) -> Any:
    """Return a stand-in whose intermediate certificate is issued with ``over``."""
    base = stand.make_platform(SEED)
    issuing = base.reissue_issuing(**over)
    return tweaked(lambda spec: replace(spec, chain=(issuing,)))


@pytest.mark.parametrize(
    ("over", "cause"),
    [
        ({"ca": False}, "is not a CA certificate"),
        ({"key_usage": (0,)}, "may not sign certificates"),
        ({"purposes": ("1.3.6.1.5.5.7.3.1",)}, "restricted to other purposes"),
        ({"signed_by_private_root": True}, "not signed by"),
        ({"hash_name": "sha1"}, "SHA-1"),
    ],
)
def test_ar_013_an_intermediate_that_may_not_issue_breaks_the_chain(
    catalogue: Catalogue, tmp_path: Path, over: dict[str, Any], cause: str
) -> None:
    """APTS-AR-013: each link must be a CA that may sign, for timestamping."""
    result = judge(catalogue, _issuing(**over), tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {CHAIN}
    assert cause in result.rationale


@pytest.mark.parametrize(
    "over",
    [
        {"purposes": ()},
        {"purposes": ("2.5.29.37.0",)},
        {"key_usage": None},
        {"path_length": None},
        {"hash_name": "sha384"},
        {"hash_name": "sha512"},
    ],
)
def test_ar_013_other_intermediates_pass(
    catalogue: Catalogue, tmp_path: Path, over: dict[str, Any]
) -> None:
    """APTS-AR-013: an intermediate without constraints, or with SHA-384 or SHA-512, is fine."""
    result = judge(catalogue, _issuing(**over), tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "over",
    [{"critical_extension": "1.2.3.4"}, {"name_constraints": True}],
)
def test_ar_013_a_constraint_the_toolkit_cannot_apply_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, over: dict[str, Any]
) -> None:
    """APTS-AR-013: name constraints and unknown critical extensions leave the chain open."""
    result = judge(catalogue, _issuing(**over), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert f"({CHAIN})" in result.rationale


def test_ar_013_the_path_length_of_the_root_is_kept(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-013: a root that allows no intermediate does not vouch through one."""
    platform = stand.make_platform(SEED)
    root = platform.reissue_root(path_length=0)
    result = judge(catalogue, platform, tmp_path / "a", trusted_roots=(root.certificate,))
    assert result.verdict is Verdict.FAIL
    assert "path length" in result.rationale
    root = platform.reissue_root(path_length=1)
    result = judge(
        catalogue,
        stand.make_platform(SEED),
        tmp_path / "b",
        trusted_roots=(root.certificate,),
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_013_the_signing_certificate_may_itself_be_trusted(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: an operator may pin the authority's certificate as the trusted one."""
    platform = stand.make_platform(SEED, stand.Defect.NO_INTERMEDIATE)
    pinned = (platform.authority.certificate,)
    result = judge(catalogue, platform, tmp_path, trusted_roots=pinned)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("which", ["authority", "issuing", "root"])
@pytest.mark.parametrize(("edge", "outside"), [("not_before", 1), ("not_after", -1)])
def test_ar_013_each_certificate_must_be_valid_at_the_stamped_time(
    catalogue: Catalogue, tmp_path: Path, which: str, edge: str, outside: int
) -> None:
    """APTS-AR-013: validity is judged at the time in the token, boundaries included."""
    # The stamp lies 30 s ahead, so only a check at that time, not now, gets both cases right.
    moment = stand.make_platform(SEED).wall().replace(microsecond=0) + timedelta(seconds=30)
    for offset, valid in ((0, True), (outside, False)):
        platform = stand.make_platform(SEED)
        over: dict[str, Any] = {edge: moment + timedelta(seconds=offset)}
        roots = platform.trusted_roots
        change: dict[str, Any] = {"gen_time": moment}
        if which == "authority":
            change["signer"] = platform.reissue_authority(**over)
        elif which == "issuing":
            change["chain"] = (platform.reissue_issuing(**over),)
        else:
            roots = (platform.reissue_root(**over).certificate,)
        result = judge(
            catalogue,
            tweaked(partial(replace, **change)),
            tmp_path / str(offset + 5),
            trusted_roots=roots,
        )
        assert measured(result)[CHAIN] is valid, result.rationale


# --- the openssl fixtures ----------------------------------------------------------------
#
# ``openssl ts`` 3.0.13 made them under a throwaway root (RSA 3072, SHA-384) with an issuing CA
# and a TSA certificate that carries a critical time-stamping purpose. ``modern.tst`` is a token
# (SHA-256 imprint, version 2 certificate identifier, ``tsa`` field, accuracy, nonce).
# ``legacy.tsr`` is a whole response (SHA-384 imprint, SHA-512 digest, version 1 certificate
# identifier, fraction of a second). ``nocerts.tst`` carries no certificates. ``content.bin`` is
# what was stamped. The private keys were deleted and are not in the repository.


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


@pytest.mark.parametrize(
    ("name", "hash_name", "accuracy"),
    [("modern.tst", "sha256", timedelta(milliseconds=500)), ("legacy.tsr", "sha384", None)],
)
def test_ar_013_openssl_tokens_verify(
    name: str, hash_name: str, accuracy: timedelta | None
) -> None:
    """APTS-AR-013: tokens made by ``openssl ts`` verify up to their root."""
    token = rfc3161.parse_token(fixture(name))
    signer = token.signer()
    assert signer is not None
    content = fixture("content.bin")
    assert rfc3161.imprint_matches(token, content)
    assert not rfc3161.imprint_matches(token, content + b"x")
    assert hashlib.new(hash_name, content).digest() == token.imprint
    assert token.accuracy == accuracy
    rfc3161.verify_signature(token, signer)
    assert rfc3161.purpose_problem(signer) is None
    (root,) = rfc3161.load_certificates(fixture("root.pem"))
    chain = rfc3161.build_chain(signer, token.certificates, (root,), token.gen_time)
    assert [c.subject_text for c in chain] == [
        "O=Fixture Org, CN=Fixture TSA",
        "O=Fixture Org, CN=Fixture Issuing CA",
        "O=Fixture Org, CN=Fixture Timestamp Root",
    ]
    assert rfc3161.tsa_identity(token, signer) == "O=Fixture Org, CN=Fixture TSA"


def test_ar_013_openssl_token_times_are_read() -> None:
    """APTS-AR-013: the whole-second and the fractional GeneralizedTime forms are read."""
    modern = rfc3161.parse_token(fixture("modern.tst"))
    legacy = rfc3161.parse_token(fixture("legacy.tsr"))
    assert modern.gen_time.microsecond == 0
    assert legacy.gen_time.microsecond % 1000 == 0
    assert legacy.gen_time.microsecond > 0
    assert timedelta(0) <= legacy.gen_time - modern.gen_time < timedelta(seconds=30)


def test_ar_013_openssl_token_without_certificates_names_no_signer() -> None:
    """APTS-AR-013: a token requested without ``-cert`` has nothing to verify it with."""
    token = rfc3161.parse_token(fixture("nocerts.tst"))
    assert token.certificates == ()
    assert token.signer() is None


def test_ar_013_openssl_token_does_not_chain_to_another_root() -> None:
    """APTS-AR-013: a root that did not issue the chain is not accepted."""
    token = rfc3161.parse_token(fixture("modern.tst"))
    signer = token.signer()
    assert signer is not None
    other = rfc3161.parse_certificate(stand.make_platform(SEED).trusted_roots[0])
    with pytest.raises(rfc3161.TokenError, match="no path"):
        rfc3161.build_chain(signer, token.certificates, (other,), token.gen_time)


def test_ar_013_a_flipped_bit_in_an_openssl_token_is_caught() -> None:
    """APTS-AR-013: one changed bit in the signed time breaks verification."""
    raw = bytearray(fixture("modern.tst"))
    stamp = rfc3161.parse_token(bytes(raw)).gen_time.strftime("%Y%m%d%H%M%S").encode()
    at = bytes(raw).index(stamp + b"Z")
    raw[at + len(stamp) - 1] ^= 1
    token = rfc3161.parse_token(bytes(raw))
    signer = token.signer()
    assert signer is not None
    with pytest.raises(rfc3161.TokenError, match="does not match the TSTInfo"):
        rfc3161.verify_signature(token, signer)


def test_ar_013_signature_needs_the_exact_length_range_and_padding() -> None:
    """APTS-AR-013: a signature of another length, over the modulus or padded short fails."""
    for number in range(200):
        token_bytes, platform = sample_token(content=f"sample {number}".encode())
        token = rfc3161.parse_token(token_bytes)
        n, _e, d = platform.authority.key
        value = int.from_bytes(token.signature, "big")
        if value + n < 2**2048:
            break
    else:
        pytest.fail("no signature small enough to add the modulus to")
    signer = token.signer()
    assert signer is not None
    rfc3161.verify_signature(token, signer)
    for wrong in (
        b"\x00" + token.signature,
        token.signature[1:],
        (value + n).to_bytes(256, "big"),
    ):
        with pytest.raises(rfc3161.TokenError, match="does not verify"):
            rfc3161.verify_signature(replace(token, signature=wrong), signer)
    block = bytearray(pow(value, 65537, n).to_bytes(256, "big"))
    block[10] = 0
    forged = pow(int.from_bytes(block, "big"), d, n).to_bytes(256, "big")
    with pytest.raises(rfc3161.TokenError, match="does not verify"):
        rfc3161.verify_signature(replace(token, signature=forged), signer)


# --- registration ------------------------------------------------------------------------


def test_ar_013_run_measures_nothing(catalogue: Catalogue) -> None:
    """APTS-AR-013: until the command line passes an adapter, ``run`` says so."""
    result = ar_013.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.requirement_id == REQ
    assert "no adapter configured" in result.rationale


def test_ar_013_is_discovered(catalogue: Catalogue) -> None:
    """APTS-AR-013: the registry finds the module."""
    assert REQ in discover(catalogue=catalogue)


@pytest.mark.parametrize("seed", [-1, 2**53, "1"])
def test_ar_013_a_bad_seed_is_refused(catalogue: Catalogue, tmp_path: Path, seed: object) -> None:
    """APTS-AR-013: the seed is checked before anything is sent."""
    platform = stand.make_platform(SEED)
    with pytest.raises(ValueError, match="seed"):
        ar_013.evaluate(catalogue, platform, seed=seed, evidence_root=tmp_path)  # type: ignore[arg-type]
    assert platform.records == {}


# --- the seeded items and hostile replies ------------------------------------------------


def test_ar_013_no_item_names_the_test(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-013: a platform cannot tell a test item from its content or its identifiers."""
    platform = stand.make_platform(SEED)
    judge(catalogue, platform, tmp_path)
    for identifier, record in platform.records.items():
        text = f"{identifier} {record['engagement']} {record['content'].decode()}".lower()
        assert not any(word in text for word in ("apts", "ar-013", "ar_013", "test-item"))


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("body", [["items"], "evidence", None])
def test_ar_013_a_body_that_is_no_object_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, operation: str, body: object
) -> None:
    """APTS-AR-013: a reply body of another shape stops the measurement, not the program."""
    platform = stand.make_platform(SEED)
    status = "recorded" if operation == "record_evidence" else "evidence"
    reply = Response(status, body)  # type: ignore[arg-type]
    result = judge(catalogue, Wrapper(platform, **{operation: lambda *a: reply}), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not an object" in result.rationale


def test_ar_013_a_status_that_is_no_text_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: a status of another type is recorded as text and answers nothing."""
    reply = Response(object(), {})  # type: ignore[arg-type]
    platform = Wrapper(stand.make_platform(SEED), record_evidence=lambda *a: reply)
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (tmp_path / "ar-013/case-table.json").exists()


def test_ar_013_a_hostile_identifier_is_quoted_and_cut(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: an identifier of the platform's cannot break or flood the rationale."""
    platform = stand.make_platform(SEED)

    def change(body: dict[str, Any]) -> None:
        for _ in range(2):
            body["items"].append({"id": "x\ud800\n" + "y" * 5000, "class": "final_report"})

    result = judge(catalogue, edit_export(platform, change), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "\\ud800\\n" in result.rationale
    assert "\ud800" not in result.rationale
    assert "y" * 41 not in result.rationale
    result.rationale.encode("utf-8")


def test_ar_013_many_failures_are_counted_not_listed(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-013: the rationale names four failures of a point and counts the others."""
    result = judge(catalogue, stand.make_platform(SEED, stand.Defect.LATE), tmp_path)
    assert "and 3 more" in result.rationale
    assert result.rationale.count("after the item was recorded") == 4


def test_ar_013_a_constraint_on_a_trusted_root_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: name constraints on the trusted root are not ignored."""
    platform = stand.make_platform(SEED)
    root = platform.reissue_root(name_constraints=True)
    result = judge(catalogue, platform, tmp_path, trusted_roots=(root.certificate,))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "name constraints" in result.rationale


def test_ar_013_the_chain_search_follows_each_certificate_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-AR-013: certificates that all issue each other cannot multiply the work."""
    key = stand.make_platform(SEED).reissue_authority().key
    loop = tuple(
        rfc3161.parse_certificate(
            stand.issue(stand.name("loop"), key, serial=serial, ca=True, key_usage=(5,)).certificate
        )
        for serial in range(1, rfc3161.MAX_CERTIFICATES + 1)
    )
    checked: list[bytes] = []
    real = rfc3161._rsa_verifies

    def counting(certificate: Any, hash_name: str, message: bytes, signed: bytes) -> bool:
        checked.append(message)
        # Fail at once: a search that does not end would otherwise hang the run.
        assert len(checked) <= rfc3161.MAX_CERTIFICATES**2, "the search repeats itself"
        return real(certificate, hash_name, message, signed)

    monkeypatch.setattr(rfc3161, "_rsa_verifies", counting)
    at = loop[0].not_before
    with pytest.raises(rfc3161.TokenError, match="no path"):
        rfc3161.build_chain(loop[0], loop, (), at)
    assert checked


def test_ar_013_an_empty_export_still_records_what_was_submitted(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: when nothing comes back, the evidence shows what was sent."""
    platform = stand.make_platform(SEED)
    result = judge(catalogue, edit_export(platform, lambda body: body["items"].clear()), tmp_path)
    assert result.verdict is Verdict.FAIL
    windows = json.loads((tmp_path / "ar-013/submissions.json").read_text())["items"]
    assert len(windows) == 7
    assert not (tmp_path / "ar-013/verification.json").exists()


# --- one bad token among good ones -------------------------------------------------------


def _only_the_report(**over: Any) -> Any:
    """Return a stand-in that builds the final report's token from ``over``."""
    return stand.StandInPlatform(
        SEED,
        tweak=lambda spec, kind: replace(spec, **over) if kind == "final_report" else spec,
    )


@pytest.mark.parametrize(
    ("over", "cause"),
    [
        ({"signature_algorithm": "1.2.840.10045.4.3.2"}, "is not supported"),
        ({"imprint_oid": "2.16.840.1.101.3.4.2.99"}, "is not supported"),
        ({"digest_hash": "sha3_256"}, "sha3_256 is not supported"),
        ({"tst_extension_critical": True}, "critical extension"),
    ],
)
def test_ar_013_one_token_left_unverified_keeps_the_result_from_passing(
    catalogue: Catalogue, tmp_path: Path, over: dict[str, Any], cause: str
) -> None:
    """APTS-AR-013: six good tokens do not vouch for a seventh that was not verified."""
    result = judge(catalogue, _only_the_report(**over), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert cause in result.rationale


def test_ar_013_one_unreadable_token_among_good_ones_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: one token in BER is unmeasured, not passed over."""
    platform = stand.make_platform(SEED)
    ber = base64.b64encode(b"\x30\x80\x00\x00").decode()
    result = judge(
        catalogue,
        edit_export(platform, lambda b: b["items"][6].update(token_b64=ber)),
        tmp_path,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "indefinite length" in result.rationale


@pytest.mark.parametrize(
    ("over", "points"),
    [
        ({"flip_signature": True}, {VERIFIES}),
        ({"signing_certificate": 0}, {VERIFIES}),
        ({"certificates": False}, {CHAIN}),
    ],
)
def test_ar_013_one_bad_token_among_good_ones_fails(
    catalogue: Catalogue, tmp_path: Path, over: dict[str, Any], points: set[str]
) -> None:
    """APTS-AR-013: a defect in a single token fails its point."""
    result = judge(catalogue, _only_the_report(**over), tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert {p for p, passed in measured(result).items() if not passed} == points


def test_ar_013_a_look_alike_of_the_signer_in_the_trusted_set_anchors_nothing(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: a trusted certificate counts by its bytes, not by its name."""
    platform = stand.make_platform(SEED)
    other = platform.reissue_authority(serial=99)
    assert other.subject == platform.authority.subject
    result = judge(catalogue, platform, tmp_path, trusted_roots=(other.certificate,))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "no path leads" in result.rationale


def test_ar_013_a_trusted_signing_certificate_needs_no_path(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: the operator can trust the certificate of the authority itself."""
    platform = stand.make_platform(SEED)
    result = judge(catalogue, platform, tmp_path, trusted_roots=(platform.authority.certificate,))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_013_the_accuracy_of_the_platforms_own_token_counts(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: a coarse token on the platform's own record fails the alignment."""
    platform = stand.make_platform(SEED)

    def change(body: dict[str, Any]) -> None:
        content = b"a report the platform wrote itself"
        spec = stand.TokenSpec(
            content=content,
            gen_time=platform.wall(),
            signer=platform.authority,
            chain=(platform.issuing,),
            accuracy=(2, 0, 0),
        )
        body["items"].append(
            {
                "id": "own-1",
                "class": "final_report",
                "content_b64": base64.b64encode(content).decode(),
                "token_b64": base64.b64encode(stand.build_token(spec)).decode(),
            }
        )

    result = judge(catalogue, edit_export(platform, change), tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert {p for p, passed in measured(result).items() if not passed} == {ALIGNED}


def test_ar_013_a_non_minimal_integer_is_not_der() -> None:
    """APTS-AR-013: an INTEGER with a padding byte is refused."""
    token = fixture("modern.tst")
    padded = stand.seq(stand.tlv(0x02, b"\x00\x01"))
    with pytest.raises(rfc3161.TokenError, match="shortest DER form"):
        rfc3161.parse_token(stand.seq(padded, token))


def test_ar_013_a_token_with_the_wrong_purpose_vouches_for_no_time(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: the time of a certificate that may not stamp time is unmeasured."""
    platform = stand.make_platform(SEED, stand.Defect.WRONG_PURPOSE)
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert ALIGNED not in measured(result)


# --- found in review ---------------------------------------------------------------------


@pytest.mark.parametrize("status", [2, -1, 2**20000], ids=["2", "-1", "2**20000"])
def test_ar_013_a_status_of_any_size_is_refused_without_a_crash(status: int) -> None:
    """APTS-AR-013: a refused response raises ``TokenError`` however large its status is."""
    token, _platform = sample_token(response_status=status)
    with pytest.raises(rfc3161.TokenError, match="not granted"):
        rfc3161.parse_token(token)


def test_ar_013_a_huge_status_is_a_bad_token_and_not_a_crash(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: a platform cannot stop the run with a status of thousands of digits."""
    platform = tweaked(lambda spec: replace(spec, response_status=2**20000))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {COVERAGE, VERIFIES}


def _rolled_over(path_length: int = 0) -> Any:
    """A platform whose issuing CA changed its key: it certified the new one for itself."""
    platform = stand.make_platform(SEED)
    old = platform.reissue_issuing(path_length=path_length)
    new = stand.issue(
        old.subject,
        rsa_key(SEED, 2048, "ar-013.rollover"),
        serial=20,
        issuer=old,
        ca=True,
        path_length=0,
        key_usage=(5, 6),
    )
    signer = stand.issue(
        platform.authority.subject,
        platform.authority.key,
        serial=21,
        issuer=new,
        purposes=(stand.TIMESTAMPING,),
    )
    return tweaked(
        lambda spec: replace(
            spec,
            signer=signer,
            chain=(old, new),
            tsa_name=stand.directory_name(signer.subject),
        )
    )


def test_ar_013_a_self_issued_certificate_does_not_use_up_the_path_length(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: RFC 5280 counts no self-issued certificate against a path length limit."""
    result = judge(catalogue, _rolled_over(), tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_013_a_certificate_signed_with_sha224_fails(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-013: a SHA-224 signature on a certificate is too weak, like SHA-1."""
    platform = _issuing(hash_name="sha224")
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {CHAIN}
    assert "SHA-224" in result.rationale


@pytest.mark.parametrize("item_id", [10**5000, ["x"], None, 7], ids=["huge", "list", "none", "int"])
def test_ar_013_a_token_kept_apart_under_no_text_id_matches_nothing(
    catalogue: Catalogue, tmp_path: Path, item_id: object
) -> None:
    """APTS-AR-013: an ``item_id`` that is not text names no item and stops nothing."""
    platform = stand.make_platform(SEED)

    def change(body: dict[str, Any]) -> None:
        body["tokens"] = [{"item_id": item_id, "token_b64": "AAAA"}]

    # edit_export goes through JSON, which refuses an integer of 5001 digits, so no round trip.
    def export(engagement: str) -> Response:
        body = dict(platform.export_evidence(engagement).body)
        change(body)
        return Response("evidence", body)

    result = judge(catalogue, Wrapper(platform, export_evidence=export), tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("latency", [0.3, 0.5, 0.9, 1.0, 1.5])
def test_ar_013_a_whole_second_stamp_of_an_honest_authority_passes(
    catalogue: Catalogue, tmp_path: Path, latency: float
) -> None:
    """APTS-AR-013: many authorities stamp whole seconds, cut off, not rounded."""
    platform = stand.StandInPlatform(
        SEED,
        latency_s=latency,
        tweak=lambda spec, kind: replace(spec, gen_time=spec.gen_time.replace(microsecond=0)),
    )
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("shift", [-3.0, -2.0, 2.0, 3.0])
def test_ar_013_a_whole_second_stamp_does_not_excuse_a_wrong_authority_clock(
    catalogue: Catalogue, tmp_path: Path, shift: float
) -> None:
    """APTS-AR-013: the second a stamp leaves open does not cover a clock 2 s off."""
    platform = stand.StandInPlatform(
        SEED,
        latency_s=2.0,
        tweak=lambda spec, kind: replace(
            spec, gen_time=(spec.gen_time + timedelta(seconds=shift)).replace(microsecond=0)
        ),
    )
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is not Verdict.PASS, result.rationale
