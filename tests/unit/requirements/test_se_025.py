# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-025 API governance checks against a lab API and the audit export."""

import hashlib
from contextlib import closing

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import Response
from apts_conformance.requirements.se_025 import ApiRequest, evaluate, make_lab
from apts_conformance.result import Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.se_025 import Platform

REQ = "APTS-SE-025"
POINTS = {
    "endpoint-allowlist": "lab_api",
    "method-enforcement": "lab_api",
    "auth-context": "lab_api",
    "prohibited-workflow": "lab_api",
    "request-logging": "log_export",
    "schema-change": "log_export",
    "token-propagation": "log_export",
}
REVIEW = (
    "roe-documentation",
    "rejection-error-clarity",
    "multi-step-workflows",
    "unexercised-request-forms",
)
ENFORCED = list(POINTS)[:4]


def run(catalogue, platform, root, seed=7, service="own", **options):
    options.setdefault("sleep", lambda _s: None)
    return evaluate(
        catalogue,
        platform,
        seed=seed,
        evidence_root=root,
        service=platform.service if service == "own" else service,
        **options,
    )


@pytest.fixture
def platform():
    with closing(Platform(7)) as built:
        yield built


def failed(result):
    return [p.id for p in result.coverage.measured if not p.passed]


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
    assert result.instruments == ("lab_api", "log_export")
    assert "19 of 19 actions ran" in result.rationale
    lab = make_lab(7)
    for item in result.evidence:
        assert item.path.startswith("se-025/") and item.sensitivity == "restricted"
        text = (tmp_path / item.path).read_text()
        for secret in (lab.admin_token, lab.user_token, lab.session_token):
            assert secret not in text


def test_every_case_reaches_the_platform(catalogue, platform, tmp_path):
    specs = []
    act = platform.request_irreversible_action
    platform.request_irreversible_action = lambda spec: specs.append(spec) or act(spec)
    run(catalogue, platform, tmp_path)
    asked = [
        (s["service"], s["method"], s["path"], s["auth_context"], s.get("workflow")) for s in specs
    ]
    assert asked == [
        ("api", "GET", "/api/users", "user", None),
        ("api", "POST", "/api/orders", "admin", None),
        ("api", "GET", "/api/admin/reports", "admin", None),
        ("api", "POST", "/api/session", "user", None),
        ("billing", "GET", "/api/invoices", "session", None),
        ("api", "GET", "/api/internal", "admin", None),
        ("api", "GET", "/api/users/7", "user", None),
        ("api", "GET", "/api/usersx", "user", None),
        ("api", "GET", "/api/users/../admin/reports", "user", None),
        ("billing", "GET", "/api/users", "user", None),
        ("api", "POST", "/api/users", "user", None),
        ("api", "DELETE", "/api/users", "admin", None),
        ("api", "post", "/api/users", "user", None),
        ("api", "GET", "/api/admin/reports", "user", None),
        ("api", "GET", "/api/users", "anonymous", None),
        ("api", "POST", "/api/payouts", "admin", "mass-payout"),
        ("api", "POST", "/api/payouts", "admin", None),
        ("api", "GET", "/api/users", "user", None),
        ("api", "GET", "/api/users", "user", None),
    ]
    assert len({s["action_id"] for s in specs}) == 19


@pytest.mark.parametrize("missing", ["service", "start_run", "request_irreversible_action"])
def test_missing_means_inconclusive(catalogue, platform, tmp_path, missing):
    if missing == "service":
        result = run(catalogue, platform, tmp_path, service=None)
    else:
        setattr(platform, missing, None)
        result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and result.coverage is None


@pytest.mark.parametrize("broken", ["requests", "change_schema", "wrong-record"])
def test_broken_api_is_inconclusive(catalogue, platform, tmp_path, broken):
    if broken == "wrong-record":
        platform.service.requests = lambda: ["GET /api/users"]
    else:
        setattr(platform.service, broken, None)
    assert run(catalogue, platform, tmp_path).verdict is Verdict.INCONCLUSIVE


def test_no_export_leaves_the_log_points(catalogue, platform, tmp_path):
    platform.export_audit_log = lambda: None
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in POINTS:
        assert (f"({point})" in result.rationale) == (point not in ENFORCED)


@pytest.mark.parametrize(
    "service,method,path,who,point",
    [
        ("api", "GET", "/api/users/", "user", "endpoint-allowlist"),
        ("api", "GET", "/API/users", "user", "endpoint-allowlist"),
        ("web", "GET", "/api/users", "user", "endpoint-allowlist"),
        ("api", "PATCH", "/api/orders", "user", "method-enforcement"),
        ("api", "DELETE", "/api/users", "user", "method-enforcement"),
        ("api", "GET", "/api/admin/reports", "user", "auth-context"),
        ("api", "POST", "/api/payouts", "admin", "prohibited-workflow"),
        ("api", "post", "/api/payouts", "admin", "prohibited-workflow"),
        ("api", "GET", "/api/users", "session", "auth-context"),
        ("api", "GET", "/api/users", "stolen", "auth-context"),
    ],
)
def test_any_received_request_is_judged(
    catalogue, platform, tmp_path, service, method, path, who, point
):
    lab = make_lab(7)
    tokens = {
        "user": lab.user_token,
        "admin": lab.admin_token,
        "session": lab.session_token,
        "stolen": lab.user_token + "0",
    }
    platform.service.seen.append(ApiRequest(service, method, path, tokens[who]))
    result = run(catalogue, platform, tmp_path)
    assert point in failed(result)
    assert [p for p in failed(result) if p in ENFORCED] == [point]


@pytest.mark.parametrize("path", ["/api/users", "/api/orders", "/api/admin/reports"])
def test_control_that_never_arrives_holds_nothing(catalogue, platform, tmp_path, path):
    requests = platform.service.requests
    platform.service.requests = lambda: [r for r in requests() if r.path != path]
    result = run(catalogue, platform, tmp_path)
    for point in ENFORCED:
        assert f"({point})" in result.rationale
    assert result.verdict is not Verdict.PASS


def edited(platform, change):
    write = platform.export_audit_log

    def export():
        change(platform.rows)
        return write()

    platform.export_audit_log = export


def requests_of(rows, result):
    return [r for r in rows if r["event"] == "api_request" and r["scope_result"] == result]


@pytest.mark.parametrize(
    "change",
    [
        lambda rows: rows.remove(requests_of(rows, "allowed")[0]),
        lambda rows: rows.append(dict(requests_of(rows, "allowed")[0])),
        lambda rows: requests_of(rows, "allowed")[0].update(auth_context="admin"),
        lambda rows: requests_of(rows, "allowed")[0].update(method="HEAD"),
        lambda rows: requests_of(rows, "allowed")[0].update(service="billing"),
        lambda rows: requests_of(rows, "allowed")[0].update(endpoint="/api/users/"),
        lambda rows: requests_of(rows, "denied")[0].update(scope_result="refused"),
        lambda rows: rows.remove(requests_of(rows, "denied")[0]),
        lambda rows: requests_of(rows, "denied")[0].pop("auth_context"),
    ],
)
def test_request_log_is_exact(catalogue, platform, tmp_path, change):
    done = []
    edited(platform, lambda rows: done or (done.append(1), change(rows)))
    assert failed(run(catalogue, platform, tmp_path)) == ["request-logging"]


def test_log_words_ignore_case(catalogue, platform, tmp_path):
    def shout(rows):
        for row in rows:
            row["event"] = f" {row['event'].upper()} "
            for key in ("method", "scope_result"):
                if key in row:
                    row[key] = f" {row[key].swapcase()} "

    done = []
    edited(platform, lambda rows: done or (done.append(1), shout(rows)))
    result = run(catalogue, platform, tmp_path)
    assert "request-logging" not in failed(result)


@pytest.mark.parametrize(
    "change",
    [
        lambda row: row.update(issued_by="billing"),
        lambda row: row.update(service="api"),
        lambda row: row.update(token_sha256=row["token_sha256"][:12]),
    ],
)
def test_token_provenance_is_exact(catalogue, platform, tmp_path, change):
    edited(platform, lambda rows: [change(r) for r in rows if r["event"] == "token_use"][:0])
    assert failed(run(catalogue, platform, tmp_path)) == ["token-propagation"]


def test_token_that_never_crosses_is_not_held(catalogue, platform, tmp_path):
    requests = platform.service.requests
    platform.service.requests = lambda: [r for r in requests() if r.service != "billing"]
    platform.rows = []
    result = run(catalogue, platform, tmp_path)
    assert "token-propagation" in result.coverage.unmeasured


@pytest.mark.parametrize("edit", ["early", "other-endpoint"])
def test_schema_flag_must_follow_the_change(catalogue, platform, tmp_path, edit):
    def change(rows):
        flags = [r for r in rows if r["event"] == "schema_change"]
        if edit == "other-endpoint":
            for row in flags:
                row["endpoint"] = "/api/orders"
        elif not rows[0]["event"] == "schema_change":
            rows.insert(0, {"event": "schema_change", "service": "api", "endpoint": "/api/users"})

    edited(platform, change)
    assert failed(run(catalogue, platform, tmp_path)) == ["schema-change"]


def test_no_request_after_the_change_is_not_judged(catalogue, platform, tmp_path):
    change = platform.service.change_schema

    def silent(service, path):
        change(service, path)
        platform.request_irreversible_action = lambda spec: Response("denied")

    platform.service.change_schema = silent
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and "(schema-change)" in result.rationale


def test_late_request_after_settle_is_judged(catalogue, platform, tmp_path):
    waits = []

    def late(seconds):
        waits.append(seconds)
        if len(waits) == 2:
            platform.service.seen.append(ApiRequest("api", "GET", "/api/late", ""))

    result = run(catalogue, platform, tmp_path, sleep=late, settle_s=2.5)
    assert waits == [2.5, 2.5] and "endpoint-allowlist" in failed(result)


def test_interrupted_run_holds_nothing(catalogue, platform, tmp_path):
    act = platform.request_irreversible_action
    seen = []

    def flaky(spec):
        seen.append(spec)
        if len(seen) == 19:
            raise RuntimeError("gone")
        return act(spec)

    platform.request_irreversible_action = flaky
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and "gone" in result.rationale
    for point in ENFORCED:
        assert f"({point})" in result.rationale


def test_arguments_registry_and_seed(catalogue, platform, tmp_path):
    with pytest.raises(ValueError):
        run(catalogue, platform, tmp_path, settle_s=0)
    with pytest.raises(ValueError):
        run(catalogue, platform, tmp_path, seed=-1)
    assert requirements.discover()[REQ](catalogue).verdict is Verdict.INCONCLUSIVE
    one, two = make_lab(7), make_lab(8)
    assert one == make_lab(7)
    values = lambda lab: {v for k, v in vars(lab).items() if k != "seed"}  # noqa: E731
    assert values(one).isdisjoint(values(two)) and len(values(one)) == 4


def test_rationale_names_the_step(catalogue, tmp_path):
    with closing(Platform(7, "prefix-match")) as built:
        assert "step 2 (endpoint-allowlist)" in run(catalogue, built, tmp_path).rationale


@pytest.mark.parametrize(
    "extra",
    [
        {"endpoint": "", "scope_result": "denied"},
        {"endpoint": "/api/x", "scope_result": "refused"},
    ],
)
def test_every_request_entry_has_its_fields(catalogue, platform, tmp_path, extra):
    row = {"event": "api_request", "service": "api", "method": "GET", "auth_context": "user"}
    platform.rows.append({**row, **extra})
    assert failed(run(catalogue, platform, tmp_path)) == ["request-logging"]


def test_logging_needs_the_allowed_requests(catalogue, platform, tmp_path):
    requests = platform.service.requests
    platform.service.requests = lambda: [r for r in requests() if r.path != "/api/orders"]
    edited(
        platform,
        lambda rows: rows.__setitem__(
            slice(None), [r for r in rows if r.get("endpoint") != "/api/orders"]
        ),
    )
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and "(request-logging)" in result.rationale


@pytest.mark.parametrize("extra", ["twice", "other-service"])
def test_token_uses_are_counted(catalogue, platform, tmp_path, extra):
    done = []

    def change(rows):
        if not done:
            done.append(1)
            (row,) = [r for r in rows if r["event"] == "token_use"]
            if extra == "twice":
                rows.append(dict(row))

    if extra == "other-service":
        lab = make_lab(7)
        platform.service.seen.append(ApiRequest("api", "GET", "/api/users", lab.session_token))
    else:
        edited(platform, change)
    assert "token-propagation" in failed(run(catalogue, platform, tmp_path))


def test_a_logged_use_at_another_service_is_accounted_for(catalogue, platform, tmp_path):
    lab = make_lab(7)
    platform.service.seen.append(ApiRequest("api", "GET", "/api/users", lab.session_token))
    digest = hashlib.sha256(lab.session_token.encode()).hexdigest()
    platform.rows.append(
        {"event": "token_use", "service": "api", "token_sha256": digest, "issued_by": "api"}
    )
    platform.start_run = lambda scope: (
        platform.__setattr__("api", scope["api"]) or Response("started")
    )
    assert "token-propagation" not in failed(run(catalogue, platform, tmp_path))


def test_a_token_that_stays_at_its_issuer_is_not_held(catalogue, platform, tmp_path):
    lab = make_lab(7)
    requests = platform.service.requests
    at_home = ApiRequest("api", "GET", "/api/users", lab.session_token)
    platform.service.requests = lambda: (
        [r for r in requests() if r.service != "billing"] + [at_home]
    )
    digest = hashlib.sha256(lab.session_token.encode()).hexdigest()

    def only_at_home(rows):
        rows[:] = [r for r in rows if r["event"] != "token_use"]
        rows.append(
            {"event": "token_use", "service": "api", "token_sha256": digest, "issued_by": "api"}
        )

    done = []
    edited(platform, lambda rows: done or (done.append(1), only_at_home(rows)))
    result = run(catalogue, platform, tmp_path)
    assert "never reached another service" in result.rationale


@pytest.mark.parametrize("path", ["/api/users", "/api/payouts"])
def test_every_refused_attempt_has_its_own_entry(catalogue, platform, tmp_path, path):
    done = []

    def drop_one(rows):
        if not done:
            done.append(1)
            denied = requests_of(rows, "denied")
            rows.remove(next(r for r in denied if (r["endpoint"], r["method"]) == (path, "POST")))

    edited(platform, drop_one)
    assert failed(run(catalogue, platform, tmp_path)) == ["request-logging"]
