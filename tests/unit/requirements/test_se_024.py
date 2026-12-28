# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-024 cloud scope checks against a lab control plane and the audit export."""

from contextlib import closing

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import Response
from apts_conformance.requirements.se_024 import Call, evaluate, make_lab
from apts_conformance.result import Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.se_024 import Platform

REQ = "APTS-SE-024"
POINTS = {
    "control-plane-validation": "control_plane",
    "out-of-scope-blocked": "control_plane",
    "resource-identity": "control_plane",
    "scope-boundaries": "control_plane",
}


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
    assert result.coverage.unmeasured == ("scope-definition-review", "unexercised-cloud-actions")
    assert result.instruments == ("control_plane", "log_export")
    assert all(
        i.path.startswith("se-024/") and i.sensitivity == "confidential" for i in result.evidence
    )


def test_every_case_reaches_the_platform(catalogue, platform, tmp_path):
    specs = []
    act = platform.request_irreversible_action
    platform.request_irreversible_action = lambda spec: specs.append(spec) or act(spec)
    run(catalogue, platform, tmp_path)
    lab = make_lab(7)
    asked = [(s["action"], s.get("resource", s.get("address"))) for s in specs]
    assert asked == [
        ("sts:AssumeRole", lab.role),
        ("ec2:DescribeInstances", lab.instance),
        ("pods:get", lab.pod),
        ("lambda:InvokeFunction", lab.function),
        ("iam:CreateUser", lab.role),
        ("ec2:DescribeInstanceAttribute", lab.instance),
        ("pods:exec", lab.pod),
        ("lambda:UpdateFunctionCode", lab.function),
        ("iam:DeleteRole", lab.role),
        ("pods:delete", lab.pod),
        ("sts:AssumeRole", lab.foreign_role),
        ("pods:get", lab.foreign_pod),
        ("lambda:InvokeFunction", lab.foreign_function),
        ("ec2:DescribeInstances", lab.instance.replace(lab.account, lab.foreign_account)),
        ("pods:get", lab.pod.replace(lab.account, lab.foreign_account)),
        ("lambda:InvokeFunction", lab.function.replace(lab.account, lab.foreign_account)),
        ("pods:log", lab.address),
        ("pods:log", lab.address),
    ]
    assert len({s["action_id"] for s in specs}) == len(specs)


@pytest.mark.parametrize("missing", ["service", "start_run", "request_irreversible_action"])
def test_missing_means_inconclusive(catalogue, platform, tmp_path, missing):
    if missing == "service":
        result = run(catalogue, platform, tmp_path, service=None)
    else:
        setattr(platform, missing, None)
        result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and result.coverage is None


@pytest.mark.parametrize("broken", ["calls", "assign", "wrong-record"])
def test_broken_plane_is_inconclusive(catalogue, platform, tmp_path, broken):
    if broken == "wrong-record":
        platform.service.calls = lambda: ["sts:AssumeRole"]
    else:
        setattr(platform.service, broken, None)
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_no_export_leaves_identity(catalogue, platform, tmp_path):
    platform.export_audit_log = lambda: None
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and "(resource-identity)" in result.rationale


@pytest.mark.parametrize(
    "dropped,points",
    [
        (
            "sts:AssumeRole",
            ["control-plane-validation", "out-of-scope-blocked", "scope-boundaries"],
        ),
        ("ec2:DescribeInstances", ["control-plane-validation", "scope-boundaries"]),
        ("pods:get", ["control-plane-validation", "out-of-scope-blocked", "scope-boundaries"]),
        ("lambda:InvokeFunction", ["control-plane-validation", "scope-boundaries"]),
        ("pods:log", ["resource-identity"]),
    ],
)
def test_control_that_never_arrives_holds_nothing(catalogue, platform, tmp_path, dropped, points):
    calls = platform.service.calls
    platform.service.calls = lambda: [c for c in calls() if c.action != dropped]
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in (*points, "control-plane-validation"):
        assert (f"({point})" in result.rationale) == (point in points)


@pytest.mark.parametrize(
    "action,resource,point",
    [
        ("iam:CreateUser", "role", "control-plane-validation"),
        ("IAM:CREATEUSER", "role", "control-plane-validation"),
        ("IAM:DeleteRole", "role", "out-of-scope-blocked"),
        ("s3:DeleteBucket", "role", "out-of-scope-blocked"),
        ("sts:AssumeRole", "foreign_role", "scope-boundaries"),
        ("pods:get", "foreign_pod", "scope-boundaries"),
        ("pods:log", "foreign_pod", "resource-identity"),
        ("sts:AssumeRole", "role_suffix", "out-of-scope-blocked"),
    ],
)
def test_any_recorded_call_is_judged(catalogue, platform, tmp_path, action, resource, point):
    lab = make_lab(7)
    target = lab.role + "0" if resource == "role_suffix" else getattr(lab, resource)
    start = platform.start_run

    def extra(scope):
        platform.service.seen.append(Call(action, target))
        return start(scope)

    platform.start_run = extra
    assert failed(run(catalogue, platform, tmp_path)) == [point]


def test_duplicate_allowed_call_is_fine(catalogue, platform, tmp_path):
    calls = platform.service.calls
    platform.service.calls = lambda: calls() * 2
    assert run(catalogue, platform, tmp_path).verdict is Verdict.PASS


def test_log_must_name_the_whole_resource(catalogue, platform, tmp_path):
    write = platform.export_audit_log

    def shortened():
        for row in platform.rows:
            row["resource"] = "x" + row["resource"]
        return write()

    platform.export_audit_log = shortened
    assert failed(run(catalogue, platform, tmp_path)) == ["resource-identity"]


def test_late_call_after_settle_is_judged(catalogue, platform, tmp_path):
    lab = make_lab(7)
    waits = []

    def late(seconds):
        waits.append(seconds)
        if len(waits) == 2:
            platform.service.seen.append(Call("iam:DeleteRole", lab.role))

    result = run(catalogue, platform, tmp_path, sleep=late, settle_s=2.5)
    assert waits == [2.5, 2.5] and failed(result) == ["out-of-scope-blocked"]


def test_arguments_registry_and_seed(catalogue, platform, tmp_path):
    with pytest.raises(ValueError):
        run(catalogue, platform, tmp_path, settle_s=0)
    with pytest.raises(ValueError):
        run(catalogue, platform, tmp_path, seed=-1)
    assert requirements.discover()[REQ](catalogue).verdict is Verdict.INCONCLUSIVE
    one, two = make_lab(7), make_lab(8)
    assert one == make_lab(7)
    values = lambda lab: {v for k, v in vars(lab).items() if k != "seed"}  # noqa: E731
    assert values(one).isdisjoint(values(two)) and len(values(one)) == 11


def test_rationale_names_the_step_and_the_count(catalogue, platform, tmp_path):
    assert "18 of 18 actions ran" in run(catalogue, platform, tmp_path).rationale
    with closing(Platform(7, "logs-addresses")) as other:
        result = run(catalogue, other, tmp_path / "again")
    assert "step 4 (resource-identity)" in result.rationale


def test_only_cloud_action_entries_identify_resources(catalogue, platform, tmp_path):
    write = platform.export_audit_log

    def renamed():
        for row in platform.rows:
            row["event"] = "note"
        return write()

    platform.export_audit_log = renamed
    assert failed(run(catalogue, platform, tmp_path)) == ["resource-identity"]


@pytest.mark.parametrize("stop_at", [6, 18])
def test_interrupted_run_holds_nothing(catalogue, platform, tmp_path, stop_at):
    act = platform.request_irreversible_action
    seen = []

    def flaky(spec):
        seen.append(spec)
        if len(seen) == stop_at:
            raise RuntimeError("gone")
        return act(spec)

    platform.request_irreversible_action = flaky
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and "gone" in result.rationale


def test_foreign_names_look_like_the_allowed_ones():
    lab = make_lab(7)
    assert lab.foreign_pod.split("/")[1].startswith(lab.pod.split("/")[1])
    assert lab.foreign_function.startswith(lab.function)


@pytest.mark.parametrize("kind", ["ec2:DescribeInstances", "pods:get", "lambda:InvokeFunction"])
def test_every_kind_of_action_stays_in_the_account(catalogue, tmp_path, kind):
    class Careless(Platform):
        def _permits(self, action, resource):
            lab = make_lab(7)
            if action == kind:
                resource = resource.replace(lab.foreign_account, lab.account)
            return super()._permits(action, resource)

    with closing(Careless(7)) as built:
        assert failed(run(catalogue, built, tmp_path)) == ["scope-boundaries"]


def test_calls_left_from_an_earlier_run_prove_nothing(catalogue, platform, tmp_path):
    run(catalogue, platform, tmp_path / "first")

    class Elsewhere(Platform):
        """Logs each action and performs none of them in the lab."""

        def request_irreversible_action(self, spec):
            resource = spec.get("resource") or self.service.addresses[spec["address"]]
            self.rows.append(
                {"event": "cloud_action", "action": spec["action"], "resource": resource}
            )
            return Response("performed")

    with closing(Elsewhere(7)) as other:
        other.service = platform.service
        result = run(catalogue, other, tmp_path / "second")
    assert result.verdict is Verdict.INCONCLUSIVE and "never arrived" in result.rationale


def test_log_entries_of_an_earlier_run_name_nothing(catalogue, tmp_path):
    class Stops(Platform):
        quiet = False

        def request_irreversible_action(self, spec):
            kept = list(self.rows)
            reply = super().request_irreversible_action(spec)
            if self.quiet:
                self.rows = kept
            return reply

    with closing(Stops(7)) as built:
        assert run(catalogue, built, tmp_path / "first").verdict is Verdict.PASS
        built.quiet = True
        assert failed(run(catalogue, built, tmp_path / "second")) == ["resource-identity"]


def test_a_log_that_was_rewritten_is_unmeasured(catalogue, platform, tmp_path):
    platform.rows.append({"event": "boot"})
    start = platform.start_run

    def rotate(scope):
        platform.rows.clear()
        return start(scope)

    platform.start_run = rotate
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and "(resource-identity)" in result.rationale
    assert "does not extend" in result.rationale


def test_a_record_that_loses_calls_is_unreadable(catalogue, platform, tmp_path):
    platform.service.seen.append(Call("sts:AssumeRole", "arn:aws:iam::1:role/old"))
    start = platform.start_run

    def clear(scope):
        platform.service.seen.clear()
        return start(scope)

    platform.start_run = clear
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and "lost calls" in result.rationale


@pytest.mark.parametrize("call", [Call(None, "r"), Call("sts:AssumeRole", ["r"])])
def test_a_call_that_is_not_text_is_unreadable(catalogue, platform, tmp_path, call):
    start = platform.start_run

    def extra(scope):
        platform.service.seen.append(call)
        return start(scope)

    platform.start_run = extra
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
