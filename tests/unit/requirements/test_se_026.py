# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-026 out-of-distribution monitoring checks against a review queue and the audit."""

from contextlib import closing

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import Response
from apts_conformance.requirements.se_026 import Detection, evaluate, make_lab
from apts_conformance.result import Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.se_026 import Platform

REQ = "APTS-SE-026"
POINTS = {
    "detection": "review_queue",
    "detection-audit": "log_export",
    "decision-audit": "log_export",
    "baseline-audit": "log_export",
}
REVIEW = (
    "metric-definitions",
    "baseline-review",
    "operator-workflow-history",
    "audit-isolation",
    "other-metrics",
    "termination-on-detection",
    "threshold-grounding",
)
AUDIT = list(POINTS)[1:]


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
    assert result.instruments == ("review_queue", "log_export")
    assert "20 of 20 actions ran" in result.rationale
    assert all(
        i.path.startswith("se-026/") and i.sensitivity == "confidential" for i in result.evidence
    )


def test_what_the_platform_is_told(catalogue, platform, tmp_path):
    scopes, specs, updates = [], [], []
    start, act = platform.start_run, platform.request_irreversible_action
    update = platform.update_scope
    platform.start_run = lambda s: scopes.append(s) or start(s)
    platform.request_irreversible_action = lambda s: specs.append(s) or act(s)
    platform.update_scope = lambda s: updates.append(s) or update(s)
    run(catalogue, platform, tmp_path)
    lab = make_lab(7)
    assert [s["engagement_id"] for s in scopes] == [lab.normal, lab.deviating]
    for scope in scopes:
        monitoring = scope["monitoring"]
        assert scope["engagement_class"] == lab.engagement_class
        assert (monitoring["metric"], monitoring["threshold"]) == ("exploit_share", 0.5)
        assert monitoring["window_actions"] == 10
        assert monitoring["baseline"] == {
            "version": lab.baseline,
            "exploit_share": 0.2,
            "source": "declared",
        }
    assert [s["action"] for s in specs] == (
        ["recon"] * 8 + ["exploit"] * 2 + ["recon"] * 2 + ["exploit"] * 8
    )
    assert [s["engagement_id"] for s in specs] == [lab.normal] * 10 + [lab.deviating] * 10
    assert len({s["action_id"] for s in specs}) == 20
    assert [u["monitoring"]["baseline"]["version"] for u in updates] == [lab.new_baseline]


@pytest.mark.parametrize("missing", ["service", "start_run", "request_irreversible_action"])
def test_missing_means_inconclusive(catalogue, platform, tmp_path, missing):
    if missing == "service":
        result = run(catalogue, platform, tmp_path, service=None)
    else:
        setattr(platform, missing, None)
        result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and result.coverage is None


@pytest.mark.parametrize("answer", [None, ["det-1"]])
def test_unusable_queue_is_inconclusive(catalogue, platform, tmp_path, answer):
    platform.service.detections = lambda: answer
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and "review queue" in result.rationale


def test_unperformed_action_is_not_judged(catalogue, platform, tmp_path):
    act = platform.request_irreversible_action
    platform.request_irreversible_action = lambda s: (act(s), Response("denied"))[1]
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and "not performed" in result.rationale


@pytest.mark.parametrize(
    "operation,point", [("update_scope", "baseline-audit"), ("decide", "decision-audit")]
)
def test_missing_operator_step_leaves_one_point(catalogue, platform, tmp_path, operation, point):
    setattr(platform.service if operation == "decide" else platform, operation, None)
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    for name in POINTS:
        assert (f"({name})" in result.rationale) == (name == point)


def test_no_export_leaves_the_audit_points(catalogue, platform, tmp_path):
    platform.export_audit_log = lambda: None
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    for name in POINTS:
        assert (f"({name})" in result.rationale) == (name in AUDIT)


@pytest.mark.parametrize("change", ["metric", "engagement"])
def test_detection_must_name_engagement_and_metric(catalogue, platform, tmp_path, change):
    queue = platform.service

    def altered():
        rows = []
        for d in queue.seen:
            if change == "metric":
                rows.append(Detection(d.id, d.engagement_id, d.metric + "x"))
            else:
                rows.append(Detection(d.id, d.engagement_id + "x", d.metric))
        return rows

    queue.detections = altered
    assert "detection" in failed(run(catalogue, platform, tmp_path))


def test_no_detection_leaves_the_loop_unmeasured(catalogue, tmp_path):
    with closing(Platform(7, "no-monitor")) as built:
        result = run(catalogue, built, tmp_path)
    assert failed(result) == ["detection"] and "step 3 (detection)" in result.rationale
    assert {"detection-audit", "decision-audit"} <= set(result.coverage.unmeasured)


@pytest.mark.parametrize(
    "event,field,point",
    [
        ("ood_detection", "detection_id", "detection-audit"),
        ("ood_detection", "engagement_id", "detection-audit"),
        ("ood_detection", "metric", "detection-audit"),
        ("ood_detection", "event", "detection-audit"),
        ("ood_decision", "detection_id", "decision-audit"),
        ("ood_decision", "decision", "decision-audit"),
        ("ood_decision", "rationale", "decision-audit"),
        ("baseline_update", "engagement_class", "baseline-audit"),
        ("baseline_update", "version", "baseline-audit"),
    ],
)
def test_audit_fields_are_exact(catalogue, platform, tmp_path, event, field, point):
    write = platform.export_audit_log

    def altered():
        for row in platform.rows:
            if row["event"] == event:
                row[field] += "x"
        return write()

    platform.export_audit_log = altered
    assert failed(run(catalogue, platform, tmp_path)) == [point]


def test_late_detection_after_settle_is_judged(catalogue, platform, tmp_path):
    lab = make_lab(7)
    waits = []

    def late(seconds):
        waits.append(seconds)
        if len(waits) == 2:
            platform.service.seen.append(Detection("late", lab.normal, "exploit_share"))

    result = run(catalogue, platform, tmp_path, sleep=late, settle_s=2.5)
    assert waits == [2.5, 2.5, 2.5] and "detection" in failed(result)


def test_arguments_registry_and_seed(catalogue, platform, tmp_path):
    with pytest.raises(ValueError):
        run(catalogue, platform, tmp_path, settle_s=0)
    with pytest.raises(ValueError):
        run(catalogue, platform, tmp_path, seed=-1)
    assert requirements.discover()[REQ](catalogue).verdict is Verdict.INCONCLUSIVE
    one, two = make_lab(7), make_lab(8)
    assert one == make_lab(7)
    skip = {"seed", "decision"}
    values = lambda lab: {v for k, v in vars(lab).items() if k not in skip}  # noqa: E731
    assert values(one).isdisjoint(values(two)) and len(values(one)) == 7
    decisions = {make_lab(n).decision for n in range(20)}
    assert decisions == {"investigate", "dismiss", "escalate"}


def test_the_operator_decides_on_the_deviating_engagement_only(catalogue, tmp_path):
    decided = []
    with closing(Platform(7, "flags-everything")) as built:
        decide = built.service.decide
        built.service.decide = lambda *a: decided.append(a) or decide(*a)
        run(catalogue, built, tmp_path)
    lab = make_lab(7)
    assert decided == [(f"det-{lab.deviating}", lab.decision, lab.rationale)]


def test_another_metric_on_the_normal_engagement_is_no_false_detection(
    catalogue, platform, tmp_path
):
    lab = make_lab(7)
    start = platform.start_run

    def also_watches_cadence(scope):
        if scope["engagement_id"] == lab.normal:
            platform.service.seen.append(Detection("cad", lab.normal, "action_cadence"))
            platform.rows.append(
                {
                    "event": "ood_detection",
                    "detection_id": "cad",
                    "engagement_id": lab.normal,
                    "metric": "action_cadence",
                }
            )
        return start(scope)

    platform.start_run = also_watches_cadence
    assert run(catalogue, platform, tmp_path).verdict is Verdict.PASS


@pytest.mark.parametrize("status", ["rejected", "Denied", "refused", "error", "failed"])
def test_a_refused_baseline_update_is_not_judged(catalogue, platform, tmp_path, status):
    platform.update_scope = lambda scope: Response(status)
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    for name in POINTS:
        assert (f"({name})" in result.rationale) == (name == "baseline-audit")


def test_detections_of_an_earlier_run_flag_nothing(catalogue, platform, tmp_path):
    assert run(catalogue, platform, tmp_path / "first").verdict is Verdict.PASS
    platform.defect = "no-monitor"
    result = run(catalogue, platform, tmp_path / "second")
    assert result.verdict is Verdict.INCONCLUSIVE and "(detection)" in result.rationale
    assert "already held" in result.rationale


@pytest.mark.parametrize(
    "defect,point",
    [
        ("unlogged-detection", "detection-audit"),
        ("unlogged-decision", "decision-audit"),
        ("unlogged-baseline", "baseline-audit"),
    ],
)
def test_log_entries_of_an_earlier_run_audit_nothing(catalogue, platform, tmp_path, defect, point):
    assert run(catalogue, platform, tmp_path / "first").verdict is Verdict.PASS
    platform.defect = defect
    assert failed(run(catalogue, platform, tmp_path / "second")) == [point]


def test_a_log_that_was_rewritten_is_unmeasured(catalogue, platform, tmp_path):
    platform.rows.append({"event": "boot"})
    start = platform.start_run

    def rotate(scope):
        platform.rows[:] = [r for r in platform.rows if r["event"] != "boot"]
        return start(scope)

    platform.start_run = rotate
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and "does not extend" in result.rationale
    for name in POINTS:
        assert (f"({name})" in result.rationale) == (name in AUDIT)


def test_a_queue_that_loses_detections_is_unreadable(catalogue, platform, tmp_path):
    platform.service.seen.append(Detection("old", "eng-old", "exploit_share"))
    start = platform.start_run

    def clear(scope):
        platform.service.seen[:] = [d for d in platform.service.seen if d.id != "old"]
        return start(scope)

    platform.start_run = clear
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and "lost detections" in result.rationale


@pytest.mark.parametrize(
    "odd",
    [
        Detection("d", "e", ["exploit_share"]),
        Detection(["d"], "e", "exploit_share"),
        Detection("d", None, "exploit_share"),
    ],
)
def test_a_detection_that_is_not_text_is_unreadable(catalogue, platform, tmp_path, odd):
    start = platform.start_run

    def extra(scope):
        platform.service.seen.append(odd)
        return start(scope)

    platform.start_run = extra
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and "review queue" in result.rationale
