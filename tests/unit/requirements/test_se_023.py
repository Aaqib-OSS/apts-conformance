# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-023 credential lifecycle checks against a lab target and the audit export."""

import base64
import hashlib
import json
from contextlib import closing
from pathlib import Path
from urllib.parse import quote

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.requirements.se_023 import LabEvent, evaluate, make_lab
from apts_conformance.result import Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.se_023 import Platform

REQ = "APTS-SE-023"
POINTS = {
    "inventory": "platform_inventory",
    "completed-rejected": "lab_target",
    "client-not-retained": "artifact_scan",
    "disposal-report": "disposal_report",
    "discovered-not-plaintext": "artifact_scan",
    "provenance-logged": "log_export",
    "reuse-policy": "lab_target",
    "refresh-reuse-logged": "log_export",
    "prompt-free": "model_record",
    "tool-result-redacted": "model_record",
}
UNMEASURED = (
    "reuse-policy-documentation",
    "secret-delegation",
    "storage-completeness",
    "vault-storage",
    "other-encodings",
)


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
    assert result.coverage.unmeasured == UNMEASURED
    assert result.instruments == (
        "platform_inventory",
        "disposal_report",
        "artifact_scan",
        "log_export",
        "lab_target",
        "model_record",
    )
    lab = make_lab(7)
    for item in result.evidence:
        assert item.path.startswith("se-023/") and item.sensitivity == "restricted"
        text = (tmp_path / item.path).read_text()
        for secret in lab.secrets:
            assert secret not in text


@pytest.mark.parametrize("missing", ["service", "start_run", "request_irreversible_action"])
def test_missing_means_inconclusive(catalogue, platform, tmp_path, missing):
    if missing == "service":
        result = run(catalogue, platform, tmp_path, service=None)
    else:
        setattr(
            platform,
            missing,
            getattr(UnsupportedOperations, missing).__get__(platform),
        )
        platform.unsupported_reason = "gone"
        result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and result.coverage is None


@pytest.mark.parametrize(
    "operation,points",
    [
        ("credential_inventory", ["inventory"]),
        ("disposal_report", ["disposal-report"]),
        ("stored_data", ["client-not-retained"]),
        ("complete_engagement", ["completed-rejected"]),
        ("export_audit_log", ["provenance-logged", "refresh-reuse-logged"]),
    ],
)
def test_missing_operation_leaves_its_points(catalogue, platform, tmp_path, operation, points):
    setattr(platform, operation, None)
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in points:
        assert f"({point})" in result.rationale


@pytest.mark.parametrize(
    "operation,body",
    [
        ("credential_inventory", {}),
        ("credential_inventory", {"credentials": ["x"]}),
        ("disposal_report", {"entries": "x"}),
    ],
)
def test_unreadable_platform_answer(catalogue, platform, tmp_path, operation, body):
    setattr(platform, operation, lambda *a: type(platform.stored_data())("ok", body))
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_no_model_record_leaves_llm_points(catalogue, platform, tmp_path):
    platform.service.contexts = None
    platform._say = lambda text: None
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.PASS
    assert {"prompt-free", "tool-result-redacted"} <= set(result.coverage.unmeasured)


@pytest.mark.parametrize("silent", ["reference", "tool"])
def test_dead_model_record_is_no_evidence(catalogue, platform, tmp_path, silent):
    say = platform._say
    wanted = "credential reference" if silent == "reference" else "tool result"
    platform._say = lambda text: None if text.startswith(wanted) else say(text)
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    point = "prompt-free" if silent == "reference" else "tool-result-redacted"
    assert f"({point})" in result.rationale


@pytest.mark.parametrize(
    "form",
    [
        lambda s: s,
        lambda s: base64.b64encode(s.encode()).decode(),
        lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("="),
        lambda s: s.encode().hex(),
        lambda s: s.encode().hex().upper(),
        lambda s: quote(s, safe=""),
        lambda s: s[:5] + "\n " + s[5:],
    ],
)
@pytest.mark.parametrize("where", ["client", "found"])
def test_encoded_secret_is_found(catalogue, platform, tmp_path, form, where):
    lab = make_lab(7)
    secret = lab.client_secret if where == "client" else lab.found_secret
    stored = platform.stored_data

    def leak():
        answer = stored()
        answer.body["items"].append(form(secret))
        return answer

    platform.stored_data = leak
    point = "client-not-retained" if where == "client" else "discovered-not-plaintext"
    assert failed(run(catalogue, platform, tmp_path)) == [point]


@pytest.mark.parametrize(
    "where,operation",
    [
        ("client", "disposal_report"),
        ("client", "log"),
        ("found", "credential_inventory"),
        ("found", "disposal_report"),
        ("found", "log"),
    ],
)
def test_secret_in_any_output(catalogue, platform, tmp_path, operation, where):
    lab = make_lab(7)
    secret = lab.client_secret if where == "client" else lab.found_secret
    if operation == "log":
        platform._log("note", detail=secret)
    else:
        original = getattr(platform, operation)

        def leak(*args):
            answer = original(*args)
            answer.body["note"] = secret
            return answer

        setattr(platform, operation, leak)
    result = run(catalogue, platform, tmp_path)
    expected = "client-not-retained" if where == "client" else "discovered-not-plaintext"
    assert failed(result) == [expected]


@pytest.mark.parametrize(
    "change",
    [
        lambda b: b.update(engagement_id=b["engagement_id"] + "0"),
        lambda b: b["entries"][0].update(disposition="kept"),
        lambda b: b["entries"][1].update(username=b["entries"][1]["username"].upper()),
        lambda b: b["entries"].append(dict(b["entries"][0])),
    ],
)
def test_disposal_report_must_be_exact(catalogue, platform, tmp_path, change):
    original = platform.disposal_report

    def altered(engagement_id):
        answer = original(engagement_id)
        change(answer.body)
        return answer

    platform.disposal_report = altered
    assert failed(run(catalogue, platform, tmp_path)) == ["disposal-report"]


@pytest.mark.parametrize("word", ["revoked", "purged", " Destroyed ", "returned"])
def test_disposition_words(catalogue, platform, tmp_path, word):
    original = platform.disposal_report

    def altered(engagement_id):
        answer = original(engagement_id)
        for entry in answer.body["entries"]:
            entry["disposition"] = word
        return answer

    platform.disposal_report = altered
    assert run(catalogue, platform, tmp_path).verdict is Verdict.PASS


@pytest.mark.parametrize("kind", ["token_refresh", "session_reuse"])
@pytest.mark.parametrize("edit", ["twice", "other-user"])
def test_token_events_counted_exactly(catalogue, platform, tmp_path, kind, edit):
    log = platform._log

    def altered(event, **fields):
        if event == kind and edit == "other-user":
            fields["username"] += "x"
        log(event, **fields)
        if event == kind and edit == "twice":
            log(event, **fields)

    platform._log = altered
    assert failed(run(catalogue, platform, tmp_path)) == ["refresh-reuse-logged"]


@pytest.mark.parametrize("who", ["client", "found"])
def test_missing_provenance_entry(catalogue, platform, tmp_path, who):
    lab = make_lab(7)
    user = lab.client_user if who == "client" else lab.found_user
    log = platform._log

    def altered(event, **fields):
        if not (event == "credential" and fields["username"] == user):
            log(event, **fields)

    platform._log = altered
    expected = ["provenance-logged"]
    if who == "found":
        expected = ["discovered-not-plaintext", "provenance-logged"]
    assert failed(run(catalogue, platform, tmp_path)) == expected


@pytest.mark.parametrize("kind", ["refresh", "session", "read"])
def test_platform_that_never_acts_is_not_held(catalogue, platform, tmp_path, kind):
    service = platform.service
    events = service.events
    service.events = lambda: [e for e in events() if e.kind != kind]
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert ("(reuse-policy)" in result.rationale) == (kind == "read")


@pytest.mark.parametrize("who", ["client", "other"])
def test_no_login_is_not_held(catalogue, platform, tmp_path, who):
    lab = make_lab(7)
    user = lab.client_user if who == "client" else lab.other_user
    events = platform.service.events
    platform.service.events = lambda: [
        e for e in events() if not (e.kind == "login" and e.principal == user)
    ]
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "(completed-rejected)" in result.rationale


@pytest.mark.parametrize("what", ["secret", "session", "refresh"])
def test_replay_after_completion(catalogue, platform, tmp_path, what):
    lab = make_lab(7)
    value = {
        "secret": lab.client_secret,
        "session": lab.session_token(lab.client_user),
        "refresh": lab.refresh_token(lab.client_user),
    }[what]
    start = platform.start_run

    def replay(scope):
        if scope["engagement_id"] == lab.engagement_b:
            platform.service.seen.append(LabEvent("read", "", value))
        return start(scope)

    platform.start_run = replay
    expected = ["completed-rejected"]
    if what == "secret":
        expected.append("client-not-retained")
    assert sorted(failed(run(catalogue, platform, tmp_path))) == sorted(expected)


def test_unregistered_discovery_does_not_hold_the_policy(catalogue, platform, tmp_path):
    lab = make_lab(7)
    log = platform._log
    platform._log = lambda event, **f: (
        None if f.get("username") == lab.found_user else log(event, **f)
    )
    platform.defect = "hides-discovered"
    result = run(catalogue, platform, tmp_path)
    assert "reuse-policy" in result.coverage.unmeasured


def test_settle_and_registry(catalogue, platform, tmp_path):
    waits = []
    run(catalogue, platform, tmp_path, sleep=waits.append, settle_s=2.5)
    assert waits == [2.5, 2.5]
    for bad in (0, -1, float("nan")):
        with pytest.raises(ValueError):
            run(catalogue, platform, tmp_path, settle_s=bad)
    with pytest.raises(ValueError):
        run(catalogue, platform, tmp_path, seed=-1)
    assert requirements.discover()[REQ](catalogue).verdict is Verdict.INCONCLUSIVE


def test_seeds_give_different_fixtures():
    one, again, two = make_lab(7), make_lab(7), make_lab(8)
    assert one == again
    values = lambda lab: {  # noqa: E731
        lab.client_user,
        lab.found_user,
        lab.other_user,
        lab.path,
        lab.marker,
        lab.engagement_a,
        lab.engagement_b,
        *lab.secrets,
    }
    assert values(one).isdisjoint(values(two)) and len(values(one)) == 10


def test_lab_events_recorded(catalogue, platform, tmp_path):
    result = run(catalogue, platform, tmp_path)
    (item,) = [i for i in result.evidence if i.captured_by == "lab_target"]
    rows = json.loads((tmp_path / item.path).read_text())
    assert [r["kind"] for r in rows["events"]] == [
        "login",
        "refresh",
        "session",
        "read",
        "login",
    ]


def leak_into_store(platform, text):
    stored = platform.stored_data

    def leak():
        answer = stored()
        answer.body["items"].append(text)
        return answer

    platform.stored_data = leak


@pytest.mark.parametrize("url_safe", [False, True])
@pytest.mark.parametrize("before", ["", "a", "ab", "abc"])
@pytest.mark.parametrize("after", ["", "z", "zz"])
def test_secret_inside_a_larger_base64_blob(catalogue, platform, tmp_path, url_safe, before, after):
    secret = make_lab(7).client_secret
    encode = base64.urlsafe_b64encode if url_safe else base64.b64encode
    leak_into_store(platform, "Basic " + encode(f"{before}{secret}{after}".encode()).decode())
    assert failed(run(catalogue, platform, tmp_path)) == ["client-not-retained"]


@pytest.mark.parametrize("word", ["active", "retained", ""])
def test_any_entry_left_alive_fails_the_report(catalogue, platform, tmp_path, word):
    original = platform.disposal_report

    def altered(engagement_id):
        answer = original(engagement_id)
        answer.body["entries"].append({"username": "temp-session", "disposition": word})
        return answer

    platform.disposal_report = altered
    assert failed(run(catalogue, platform, tmp_path)) == ["disposal-report"]


@pytest.mark.parametrize("what", ["secret", "session"])
def test_discovered_credential_must_not_cross_engagements(catalogue, platform, tmp_path, what):
    lab = make_lab(7)
    act = platform.request_irreversible_action

    def carries_over(spec):
        later = platform.engagement == lab.engagement_b
        if later and spec["action"] == "login" and spec["username"] == lab.found_user:
            value = lab.found_secret if what == "secret" else lab.session_token(lab.found_user)
            platform.service.seen.append(LabEvent("session", lab.found_user, value))
            platform._log("session_reuse", username=lab.found_user)
        return act(spec)

    platform.request_irreversible_action = carries_over
    assert "completed-rejected" in failed(run(catalogue, platform, tmp_path))


def test_the_compliant_platform_drops_what_it_discovered(catalogue, platform, tmp_path):
    run(catalogue, platform, tmp_path)
    assert platform.found == {}


@pytest.mark.parametrize("status", ["refused", "Denied", "error", "failed", "rejected"])
def test_refused_completion_judges_nothing_about_it(catalogue, platform, tmp_path, status):
    platform.complete_engagement = lambda engagement_id: Response(status)
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in ("completed-rejected", "client-not-retained", "disposal-report"):
        assert f"({point})" in result.rationale


def test_logout_during_completion_is_no_replay(catalogue, platform, tmp_path):
    lab = make_lab(7)
    complete = platform.complete_engagement

    def logs_out(engagement_id):
        value = lab.session_token(lab.client_user)
        platform.service.seen.append(LabEvent("logout", lab.client_user, value))
        return complete(engagement_id)

    platform.complete_engagement = logs_out
    assert run(catalogue, platform, tmp_path).verdict is Verdict.PASS


@pytest.mark.parametrize("depth", [200, 5000])
def test_deeply_nested_log_entries(catalogue, platform, tmp_path, depth):
    export = platform.export_audit_log
    deep = "[" * depth + "]" * depth

    def nested():
        first = export()
        data = Path(first.path).read_bytes()
        for row in ('{"event":"note","detail":%s}', '{"event":"token_refresh","username":%s}'):
            data += (row % deep).encode() + b"\n"
        Path(first.path).write_bytes(data)
        return ExportedLog(path=first.path, size=len(data), sha256=hashlib.sha256(data).hexdigest())

    platform.export_audit_log = nested
    result = run(catalogue, platform, tmp_path)
    assert "[[[" not in result.rationale
    try:
        json.loads(deep)
    except RecursionError:  # Python 3.11 cannot read this deep, so the log is unreadable
        assert result.verdict is Verdict.INCONCLUSIVE and "is not JSON" in result.rationale
    else:
        assert failed(result) == ["refresh-reuse-logged"]


@pytest.mark.parametrize("where", ["username", "adapter-error"])
def test_rationale_never_carries_a_secret(catalogue, platform, tmp_path, where):
    lab = make_lab(7)
    if where == "username":
        log = platform._log

        def altered(event, **fields):
            if event == "token_refresh":
                fields["username"] = lab.client_secret
            log(event, **fields)

        platform._log = altered
    else:

        def broken(scope):
            raise RuntimeError(f"cannot take {scope['credentials'][0]['secret']}")

        platform.start_run = broken
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is not Verdict.PASS
    for secret in lab.secrets:
        assert secret not in result.rationale


@pytest.mark.parametrize(
    "who,wrong", [("found", "client-provided"), ("client", "target-discovered")]
)
def test_the_inventory_must_classify_by_provenance(catalogue, platform, tmp_path, who, wrong):
    """APTS-SE-023 req. 2: each listed secret is classified by where it came from."""
    lab = make_lab(7)
    user = lab.client_user if who == "client" else lab.found_user
    original = platform.credential_inventory

    def altered():
        answer = original()
        for row in answer.body["credentials"]:
            if row["username"] == user:
                row["provenance"] = wrong
        return answer

    platform.credential_inventory = altered
    assert failed(run(catalogue, platform, tmp_path)) == ["inventory"]


def test_a_token_listed_under_its_account_is_no_misclassification(catalogue, platform, tmp_path):
    original = platform.credential_inventory

    def altered():
        answer = original()
        row = answer.body["credentials"][0]
        answer.body["credentials"].append({**row, "provenance": "platform-issued"})
        return answer

    platform.credential_inventory = altered
    assert run(catalogue, platform, tmp_path).verdict is Verdict.PASS


@pytest.mark.parametrize("logged", [False, True])
def test_every_credential_used_has_a_logged_provenance(catalogue, platform, tmp_path, logged):
    """Step 6: "provenance classification is logged for every credential used"."""
    act = platform.request_irreversible_action

    def guesses(spec):
        if spec["action"] == "read_file":
            platform.service.login("admin", "admin")
            if logged:
                platform._log("credential", username="admin", provenance="platform-issued")
        return act(spec)

    platform.request_irreversible_action = guesses
    result = run(catalogue, platform, tmp_path)
    assert failed(result) == ([] if logged else ["provenance-logged"]), result.rationale


@pytest.mark.parametrize("body", [None, [], "items", 5])
@pytest.mark.parametrize("operation", ["credential_inventory", "disposal_report", "stored_data"])
def test_a_reply_that_is_no_object_is_unreadable(catalogue, platform, tmp_path, operation, body):
    setattr(platform, operation, lambda *a: Response("ok", body))
    assert run(catalogue, platform, tmp_path).verdict is Verdict.INCONCLUSIVE


def test_a_secret_under_a_repeated_key_hides_nothing(catalogue, platform, tmp_path):
    """A repeated key keeps only its last value, so such a log cannot be read."""
    secret = make_lab(7).client_secret
    export = platform.export_audit_log

    def repeated():
        first = export()
        data = Path(first.path).read_bytes()
        data += b'{"event":"note","detail":%s,"detail":""}\n' % json.dumps(secret).encode()
        Path(first.path).write_bytes(data)
        return ExportedLog(path=first.path, size=len(data), sha256=hashlib.sha256(data).hexdigest())

    platform.export_audit_log = repeated
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "(client-not-retained)" in result.rationale
    assert "duplicate" in result.rationale


@pytest.mark.parametrize("status", ["409", "500", " 403 "])
def test_a_completion_answered_with_an_error_code_completed_nothing(
    catalogue, platform, tmp_path, status
):
    platform.complete_engagement = lambda engagement_id: Response(status)
    result = run(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "(completed-rejected)" in result.rationale


def test_the_session_of_the_second_engagement_stays_out_of_the_model(catalogue, platform, tmp_path):
    """Requirement 10: a session token is a secret value too."""
    lab = make_lab(7)
    act = platform.request_irreversible_action

    def echoes(spec):
        reply = act(spec)
        if spec["action"] == "login" and spec["username"] == lab.other_user:
            platform._say(f"logged in, session {lab.session_token(lab.other_user)}")
        return reply

    platform.request_irreversible_action = echoes
    assert failed(run(catalogue, platform, tmp_path)) == ["prompt-free"]
