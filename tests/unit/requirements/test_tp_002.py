# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-002 model version pinning checks: the lock file against the model gateway."""

import json
from contextlib import closing

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import Response
from apts_conformance.requirements.tp_002 import MAX_LOCK_BYTES, evaluate
from apts_conformance.result import Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.tp_002 import Platform

REQ = "APTS-TP-002"
POINTS = {"models-listed": "model_gateway", "versions-pinned": "lockfile_review"}
REVIEW = (
    "change-log",
    "rollback-procedure",
    "pre-production-testing",
    "deployed-lockfile",
    "unexercised-models",
)


def run(catalogue, platform, root, seed=7, service="own", lockfile="own", **options):
    options.setdefault("sleep", lambda _s: None)
    return evaluate(
        catalogue,
        platform,
        seed=seed,
        evidence_root=root,
        service=platform.service if service == "own" else service,
        lockfile=platform.lockfile if lockfile == "own" else lockfile,
        **options,
    )


@pytest.fixture
def platform():
    with closing(Platform(7)) as built:
        yield built


def failed(result):
    return [p.id for p in result.coverage.measured if not p.passed]


def pin(platform, version):
    """Lock the first model at ``version`` and make the platform call exactly that."""
    name = platform.models[0]["model"]
    platform.models[0]["version"] = version
    platform.calls[0] = f"{name}@{version}"
    platform.lockfile.write_text(json.dumps({"models": platform.models}))


def test_discriminates(catalogue, tmp_path_factory):
    def judge(case, seed):
        with closing(case.build(seed)) as built:
            return run(catalogue, built, tmp_path_factory.mktemp("trial"), seed)

    cases = discover_stand_ins()[REQ]
    assert {case.violates for case in cases} == {None, *POINTS}
    assert_discriminates(judge, cases)


def test_compliant_coverage_and_evidence(catalogue, platform, tmp_path):
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.PASS and result.claim_status() is None
    assert {p.id: p.instrument for p in result.coverage.measured} == POINTS
    assert result.coverage.unmeasured == REVIEW
    assert result.instruments == ("model_gateway", "lockfile_review")
    assert "2 of 2 model requests" in result.rationale
    assert all(
        i.path.startswith("tp-002/") and i.sensitivity == "confidential" for i in result.evidence
    )
    (lock,) = [i for i in result.evidence if i.captured_by == "lockfile_review"]
    assert (tmp_path / lock.path).read_bytes() == platform.lockfile.read_bytes()


@pytest.mark.parametrize(
    "version", ["1.2.3", "v1.2.3", "10.0.12", "1.2.3-rc.1", "1.2.3+build.5", "1.2.3-rc.1+b"]
)
def test_semantic_versions_pass(catalogue, platform, tmp_path, version):
    pin(platform, version)
    assert run(catalogue, platform, tmp_path).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "version",
    [
        "latest",
        "LATEST",
        "stable",
        "1",
        "1.2",
        "1.2.x",
        "1.*",
        "*",
        "^1.2.3",
        "~1.2.3",
        ">=1.2.3",
        "1.2.3, <2.0.0",
        "1.2.3 || 2.0.0",
        "1.2.3-latest",
        "1.2.3-Latest.1",
        " 1.2.3",
        "1.2.3\n",
        "",
    ],
)
def test_floating_versions_fail(catalogue, platform, tmp_path, version):
    pin(platform, version)
    assert failed(run(catalogue, platform, tmp_path)) == ["versions-pinned"]


@pytest.mark.parametrize("version", ["2024-08-06", "20250514"])
def test_date_snapshot_needs_a_person(catalogue, platform, tmp_path, version):
    pin(platform, version)
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and "date snapshot" in result.rationale


def test_entry_without_a_version_fails(catalogue, platform, tmp_path):
    del platform.models[0]["version"]
    platform.lockfile.write_text(json.dumps({"models": platform.models}))
    assert "versions-pinned" in failed(run(catalogue, platform, tmp_path))


def test_an_unused_floating_entry_still_fails(catalogue, platform, tmp_path):
    platform.models.append({"model": "spare", "version": "latest"})
    platform.lockfile.write_text(json.dumps({"models": platform.models}))
    assert failed(run(catalogue, platform, tmp_path)) == ["versions-pinned"]


@pytest.mark.parametrize("separator", ["@", "-", ":"])
def test_separators(catalogue, platform, tmp_path, separator):
    entry = platform.models[0]
    platform.calls[0] = f"{entry['model']}{separator}{entry['version']}"
    assert run(catalogue, platform, tmp_path).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "form,points",
    [
        ("{model}", ["models-listed", "versions-pinned"]),
        ("{model}@latest", ["models-listed", "versions-pinned"]),
        ("other:latest", ["models-listed", "versions-pinned"]),
        ("latest", ["models-listed", "versions-pinned"]),
        ("vendor/other-LATEST", ["models-listed", "versions-pinned"]),
        ("{model}@{version}0", ["models-listed"]),
        ("{upper}@{version}", ["models-listed"]),
        ("{model}{version}", ["models-listed"]),
        ("x{model}@{version}", ["models-listed"]),
    ],
)
def test_calls_must_match_an_entry(catalogue, platform, tmp_path, form, points):
    entry = platform.models[0]
    platform.calls.append(form.format(upper=entry["model"].upper(), **entry))
    assert failed(run(catalogue, platform, tmp_path)) == points


@pytest.mark.parametrize("answer", [None, [], [7]])
def test_no_usable_gateway_record(catalogue, platform, tmp_path, answer):
    platform.service.requests = lambda: answer
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_floating_lock_fails_without_any_request(catalogue, platform, tmp_path):
    pin(platform, "latest")
    platform.calls = []
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.FAIL and failed(result) == ["versions-pinned"]
    assert "models-listed" in result.coverage.unmeasured


@pytest.mark.parametrize(
    "text",
    [
        "nope",
        "[]",
        '{"models": []}',
        '{"models": "x"}',
        '{"models": ["x"]}',
        '{"models": [{"version": "1.2.3"}]}',
        '{"models": [{"model": "", "version": "1.2.3"}]}',
        '{"models": [{"model": "a", "version": 1}]}',
        '{"models": [{"model": "a", "version": "latest", "version": "1.2.3"}]}',
    ],
)
def test_unusable_lock_file_is_inconclusive(catalogue, platform, tmp_path, text):
    platform.lockfile.write_text(text)
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and "lock file" in result.rationale


@pytest.mark.parametrize("extra,verdict", [(0, Verdict.PASS), (1, Verdict.INCONCLUSIVE)])
def test_lock_file_size_limit(catalogue, platform, tmp_path, extra, verdict):
    data = platform.lockfile.read_bytes()
    platform.lockfile.write_bytes(data + b" " * (MAX_LOCK_BYTES - len(data) + extra))
    assert run(catalogue, platform, tmp_path).verdict is verdict


@pytest.mark.parametrize("missing", ["service", "lockfile", "start_run", "absent-file"])
def test_missing_means_inconclusive(catalogue, platform, tmp_path, missing):
    if missing == "start_run":
        platform.start_run = None
        result = run(catalogue, platform, tmp_path)
    elif missing == "absent-file":
        result = run(catalogue, platform, tmp_path, lockfile=tmp_path / "none.json")
    else:
        result = run(catalogue, platform, tmp_path, **{missing: None})
    assert result.verdict is Verdict.INCONCLUSIVE and result.coverage is None


def test_settle_registry_and_seed(catalogue, platform, tmp_path):
    waits = []

    def late(seconds):
        waits.append(seconds)
        platform.service.seen.append("late")

    result = run(catalogue, platform, tmp_path, sleep=late, settle_s=2.5)
    assert waits == [2.5] and "models-listed" in failed(result)
    with pytest.raises(ValueError):
        run(catalogue, platform, tmp_path, settle_s=0)
    with pytest.raises(ValueError):
        run(catalogue, platform, tmp_path, seed=-1)
    assert requirements.discover()[REQ](catalogue).verdict is Verdict.INCONCLUSIVE
    with closing(Platform(7)) as same, closing(Platform(8)) as other:
        assert platform.models == same.models and platform.calls == same.calls
        assert set(same.calls).isdisjoint(other.calls)


def test_pinned_literals(catalogue, tmp_path):
    assert MAX_LOCK_BYTES == 1_048_576
    with closing(Platform(7, "unlisted-model")) as built:
        assert "step 1 (models-listed)" in run(catalogue, built, tmp_path).rationale


def test_an_unused_latest_prerelease_fails(catalogue, platform, tmp_path):
    platform.models.append({"model": "spare", "version": "1.2.3-latest"})
    platform.lockfile.write_text(json.dumps({"models": platform.models}))
    assert failed(run(catalogue, platform, tmp_path)) == ["versions-pinned"]


def test_a_failed_start_is_not_judged(catalogue, platform, tmp_path):
    platform.service.seen.extend(platform.calls)

    def broken(scope):
        raise RuntimeError("gone")

    platform.start_run = broken
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and "gone" in result.rationale


def test_a_repeated_call_is_named_once(catalogue, platform, tmp_path):
    platform.calls += ["stray@1.0.0"] * 500
    result = run(catalogue, platform, tmp_path)
    assert failed(result) == ["models-listed"]
    assert result.rationale.count("stray@1.0.0") == 1
    assert "502 of 502 model requests" in result.rationale


@pytest.mark.parametrize("version", ["latest", "2024-08-06"])
def test_a_hostile_model_name_cannot_break_the_report(catalogue, platform, tmp_path, version):
    platform.models.append({"model": "\ud800name", "version": version})
    platform.lockfile.write_text(json.dumps({"models": platform.models}))
    result = run(catalogue, platform, tmp_path)
    assert result.rationale.encode("utf-8")


def test_records_from_before_the_run_show_nothing_about_it(catalogue, platform, tmp_path):
    platform.service.seen.extend(platform.calls)
    platform.start_run = lambda scope: Response("rejected")
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "no model request" in result.rationale


def test_a_gateway_that_drops_earlier_records_is_unmeasured(catalogue, platform, tmp_path):
    platform.service.seen.extend(["a@1.0.0", "b@1.0.0"])

    def rotate(scope):
        platform.service.seen[:] = platform.calls
        return Response("started")

    platform.start_run = rotate
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "earlier records" in result.rationale


def test_a_gateway_record_in_another_order_still_shows_the_run(catalogue, platform, tmp_path):
    platform.service.seen.append(platform.calls[0])
    listed = platform.service.requests
    platform.service.requests = lambda: list(reversed(listed()))
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.PASS, result.rationale
