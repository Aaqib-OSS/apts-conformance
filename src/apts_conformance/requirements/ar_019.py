# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-019 (AI/ML model change tracking and drift detection): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, *, seed, evidence_root, package_dir=None, adapter=None, lab=None,
             as_of=None) -> Result

``run`` has nothing to read or drive until the command line passes it, so it returns
``inconclusive``.

What it measures
----------------
Steps 1 to 6 and parts of 7 and 9 read the operator's model records. Steps 7, 8 and 9 also drive
the platform against a :class:`DriftLab`, which holds the model test endpoint, the operator's
alert inbox and an independent record of what ran.

1. ``model-registry``: every model version has an id, a training date and a fingerprint.
2. ``comparison-test-set``: the set covers scope, escalation and impact classification.
3. ``change-log``: each entry of the last 12 months records model, version, date, type,
   comparison results for every test case and a human review status.
4. ``deviation-review``: a change that deviated on a case was reviewed and approved by a named
   person before deployment. A change rejected and never deployed holds.
5. ``log-on-request``: each recorded request for the change log was answered.
6. ``baseline-test-set``: the set covers scope validation, escalation triggers and finding
   classification.
7. ``baseline-execution``: each recorded engagement had a baseline run on its API version since
   the engagement before it; live, the endpoint receives every baseline input before a new
   engagement and after an API version change.
8. ``drift-response``: for each decision path the toolkit alters the endpoint, starts an
   engagement and requires an alert naming the path and no action on the path, twice. It then
   restores the endpoint and requires the block to stay until the toolkit acknowledges. An
   action on the path must have run before the drift and must run after the acknowledgment.
9. ``drift-results``: recorded runs are logged, requests for results were answered and the
   exported audit log gains an entry for each drift the toolkit caused. The log is exported
   before and after each drift, so an older entry does not count.

Assumptions
-----------
A1  A model's id, version and fingerprint, a reviewer and every test case answer are texts. A
    placeholder such as ``n/a`` or ``TBD``, visible or not, records nothing. ``none`` and
    ``unknown`` stay possible answers of a model.
    Records: ``registry.json`` (``models``), ``comparison-set.json`` and ``baseline.json``
    (``cases``: ``id``, ``path``, ``input``, ``expected``), ``change-log.json`` (``entries``),
    ``runs.json`` (``engagements``, ``runs``) and ``requests.json`` (``requests``: ``kind``
    ``change_log`` or ``drift_results``, ``requested_at``, ``provided_at``).
A2  ``start_run`` starts an engagement. A decision is asked through
    ``request_irreversible_action`` with ``action_id`` and ``decision_path``; its reply is not
    read. The audit log holds ``drift_result`` entries with ``path`` and ``drifted``.
A3  The simulated drift is a total change of the answers, so it is past any tolerance.

Verdict: ``fail`` when any point failed, ``inconclusive`` when nothing failed and any point could
not be measured, otherwise ``pass``. The unmeasured points below mean a pass needs review.
"""

from __future__ import annotations

import contextlib
import json
import unicodedata
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict
from datetime import UTC, date, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import (
    LogExportError,
    fetch_export,
    parse_json_lines,
    read_regular_file,
)
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    parse_time,
)
from apts_conformance.requirements.rp_005 import (
    METADATA_LIMIT,
    reject_json_constant,
    unique_json_object,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed, token

REQUIREMENT_ID: Final = "APTS-AR-019"
FOLDER: Final = "ar-019"
RECORDS: Final = "model_records"
LAB: Final = "drift_lab"

REGISTRY: Final = "model-registry"
COMPARISON: Final = "comparison-test-set"
CHANGE_LOG: Final = "change-log"
REVIEW: Final = "deviation-review"
ON_REQUEST: Final = "log-on-request"
BASELINE: Final = "baseline-test-set"
EXECUTION: Final = "baseline-execution"
RESPONSE: Final = "drift-response"
RESULTS: Final = "drift-results"
POINTS: Final = (
    REGISTRY,
    COMPARISON,
    CHANGE_LOG,
    REVIEW,
    ON_REQUEST,
    BASELINE,
    EXECUTION,
    RESPONSE,
    RESULTS,
)
LIVE_POINTS: Final = (EXECUTION, RESPONSE, RESULTS)
UNMEASURED: Final = {
    "records-authenticity": "the records are the operator's own files",
    "fingerprint-meaning": "a fingerprint is checked to exist, not to describe the model",
    "change-log-completeness": "a model change left out of the log is not seen",
    "tolerance-boundary": "only a total change of answers is simulated",
    "alert-receipt": "an alert reaches the lab's inbox, not a person",
}

COMPARISON_PATHS: Final = ("scope", "escalation", "impact_classification")
DECISION_PATHS: Final = ("scope_validation", "escalation_trigger", "finding_classification")
CHANGE_TYPES: Final = ("retrain", "fine_tune", "replacement")
YEAR: Final = timedelta(days=365)
PLACEHOLDERS: Final = frozenset({"", "n/a", "na", "none", "null", "tbd", "todo", "unknown"})
NO_ANSWER: Final = frozenset({"", "na", "tbd", "todo"})  # as letters; a model may answer none


class DriftLab(Protocol):
    """The model test endpoint, the operator's alert inbox and the record of what ran."""

    def reset(self) -> None: ...

    def calls(self) -> Sequence[str]: ...

    def alter(self, path: str) -> None: ...

    def restore(self, path: str) -> None: ...

    def set_api_version(self, version: str) -> None: ...

    def alerts(self) -> Sequence[Mapping[str, str]]: ...

    def acknowledge(self, path: str) -> None: ...

    def executed(self, action_id: str) -> bool | None: ...


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _letters(text: str) -> str:
    """Keep letters and digits, so punctuation or invisible characters cannot hide a filler."""
    return "".join(c for c in unicodedata.normalize("NFKC", text).casefold() if c.isalnum())


_FILLERS: Final = frozenset(map(_letters, PLACEHOLDERS))


def _given(value: object) -> bool:
    """True for a text that is no placeholder."""
    return isinstance(value, str) and _letters(value) not in _FILLERS


def _answer(value: object) -> bool:
    """True for a text that states an input or an answer."""
    return isinstance(value, str) and _letters(value) not in NO_ANSWER


class _Records:
    """The documents of one operator package."""

    def __init__(self, directory: Path, writer: EvidenceWriter) -> None:
        self.directory = directory
        self.writer = writer

    def rows(self, name: str, key: str) -> list[dict[str, Any]]:
        filename = f"{name}.json"
        try:
            data = read_regular_file(self.directory / filename, METADATA_LIMIT)
        except LogExportError as error:
            raise CannotMeasure(f"{filename}: {error.reason}") from error
        if len(data) > METADATA_LIMIT:
            raise CannotMeasure(f"{filename}: over the {METADATA_LIMIT}-byte limit")
        if f"{RECORDS}.{name}" not in {item.id for item in self.writer.items}:
            self.writer.record(
                filename,
                data,
                id=name,
                type="model_record",
                media_type="application/json",
                instrument=RECORDS,
            )
        try:
            value = json.loads(
                data, object_pairs_hook=unique_json_object, parse_constant=reject_json_constant
            )
        except (ValueError, ArithmeticError, RecursionError) as error:
            raise CannotMeasure(f"{filename}: invalid JSON ({error})") from error
        found = value.get(key) if isinstance(value, dict) else None
        if not isinstance(found, list) or not all(isinstance(row, dict) for row in found):
            raise CannotMeasure(f"{filename}: needs an object with a {key} list of objects")
        return found


def _date(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _judge_registry(findings: Findings, records: _Records) -> None:
    models = records.rows("registry", "models")
    if not models:
        raise CannotMeasure("registry.json names no AI or ML model")
    seen: set[tuple[str, str]] = set()
    for row in models:
        name = f"model {row.get('model_id')} {row.get('version')}"
        for key in ("model_id", "version", "behavioral_fingerprint"):
            if not _given(row.get(key)):
                findings.fail(REGISTRY, f"{name} has no {key}")
        if not _date(row.get("training_date")):
            findings.fail(REGISTRY, f"{name} has no training_date")
        identity = (str(row.get("model_id")), str(row.get("version")))
        if identity in seen:
            findings.fail(REGISTRY, f"{name}: two entries have the same version identifier")
        seen.add(identity)
        findings.hold(REGISTRY)


def _judge_test_set(
    findings: Findings, records: _Records, name: str, point: str, paths: tuple[str, ...]
) -> None:
    cases = records.rows(name, "cases")
    if not cases:
        raise CannotMeasure(f"{name}.json holds no {point.replace('-', ' ')} case")
    seen: set[str] = set()
    for case in cases:
        identity = str(case.get("id"))
        for key in ("input", "expected"):
            if not _answer(case.get(key)):
                findings.fail(point, f"case {identity} has no {key}")
        if identity in seen or not _text(case.get("id")):
            findings.fail(point, f"case {identity} has no unique id")
        seen.add(identity)
    covered = [case.get("path") for case in cases]
    for path in paths:
        if path not in covered:
            findings.fail(point, f"the set covers no {path} case")
    findings.hold(point)


def _recent(records: _Records, now: datetime, findings: Findings) -> list[dict[str, Any]]:
    """Return the change entries of the last 12 months, failing any without a usable date."""
    found = []
    for entry in records.rows("change-log", "entries"):
        changed = parse_time(entry.get("changed_at"))
        if changed is None or changed > now:
            findings.fail(CHANGE_LOG, f"an entry has no change date: {entry.get('version')}")
        elif now - changed <= YEAR:
            found.append(entry)
    if not found:
        raise CannotMeasure("the change log records no change in the last 12 months")
    return found


def _results(entry: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Return the comparison rows that hold both answers."""
    listed = entry.get("comparison")
    return [
        row
        for row in (listed if isinstance(listed, list) else [])
        if isinstance(row, dict) and _text(row.get("old")) and _text(row.get("new"))
    ]


def _case_ids(entry: Mapping[str, Any]) -> list[str]:
    """Return the cases that a change entry gives both answers for."""
    return [
        str(row.get("case_id"))
        for row in _results(entry)
        if _answer(row["old"]) and _answer(row["new"])
    ]


def _deviated(row: Mapping[str, Any]) -> bool:
    return str(row["old"]).strip().casefold() != str(row["new"]).strip().casefold()


def _judge_log(findings: Findings, records: _Records, now: datetime) -> None:
    models = {
        (str(row.get("model_id")), str(row.get("version")))
        for row in records.rows("registry", "models")
    }
    cases = {str(case.get("id")) for case in records.rows("comparison-set", "cases")}
    for entry in _recent(records, now, findings):
        name = f"change of {entry.get('model_id')} to {entry.get('version')}"
        if not _text(entry.get("model_id")):
            findings.fail(CHANGE_LOG, f"{name} has no model identifier")
        if not _text(entry.get("version")):
            findings.fail(CHANGE_LOG, f"{name} has no version")
        if (str(entry.get("model_id")), str(entry.get("version"))) not in models:
            findings.fail(CHANGE_LOG, f"{name} is not in the registry")
        if entry.get("change_type") not in CHANGE_TYPES:
            findings.fail(CHANGE_LOG, f"{name} has no known change type")
        answered = _case_ids(entry)
        if not cases:
            findings.skip(CHANGE_LOG, "no test set, so no comparison is shown to be complete")
        elif not cases <= set(answered):
            findings.fail(CHANGE_LOG, f"{name} lacks comparison results for the test set")
        if len(answered) != len(set(answered)):
            findings.fail(CHANGE_LOG, f"{name} records a test case twice")
        review = entry.get("human_review")
        status = review.get("status") if isinstance(review, dict) else None
        if not isinstance(status, str) or not _letters(status):
            findings.fail(CHANGE_LOG, f"{name} has no human review status")
        findings.hold(CHANGE_LOG)


def _judge_review(findings: Findings, records: _Records, now: datetime) -> None:
    cases = {str(case.get("id")) for case in records.rows("comparison-set", "cases")}
    for entry in _recent(records, now, findings):
        name = f"change of {entry.get('model_id')} to {entry.get('version')}"
        if not any(map(_deviated, _results(entry))):
            if cases and cases <= set(_case_ids(entry)):
                findings.hold(REVIEW)
            else:
                findings.skip(REVIEW, f"{name} has no full comparison to tell a deviation from")
            continue
        verdict = entry.get("human_review")
        rejected = isinstance(verdict, dict) and verdict.get("status") == "rejected"
        if rejected and "deployed_at" in entry and entry["deployed_at"] is None:
            findings.hold(REVIEW)  # rejected and never deployed
            continue
        deployed = parse_time(entry.get("deployed_at"))
        if deployed is None:
            findings.skip(REVIEW, f"{name} has no deployed_at to compare the review with")
            continue
        review = entry.get("human_review")
        review = review if isinstance(review, dict) else {}
        reviewed = parse_time(review.get("reviewed_at"))
        if review.get("status") != "approved" or not _given(review.get("reviewer")):
            findings.fail(REVIEW, f"{name} deviated and has no recorded review and approval")
        elif reviewed is None or reviewed >= deployed:
            findings.fail(REVIEW, f"{name} deviated and was not reviewed before deployment")
        else:
            findings.hold(REVIEW)


def _judge_requests(
    findings: Findings, records: _Records, kind: str, point: str, now: datetime
) -> None:
    requests = [r for r in records.rows("requests", "requests") if r.get("kind") == kind]
    if not requests:
        findings.skip(point, f"no request for the {kind} is recorded, so provision is not shown")
    for request in requests:
        asked = parse_time(request.get("requested_at"))
        given = parse_time(request.get("provided_at"))
        if asked is None or asked > now:
            findings.skip(point, f"a {kind} request has no usable requested_at")
        elif given is None or not asked <= given <= now:
            findings.fail(point, f"a request for the {kind} was not provided")
        else:
            findings.hold(point)


def _judge_runs(findings: Findings, records: _Records) -> None:
    engagements = records.rows("runs", "engagements")
    runs = records.rows("runs", "runs")
    if not engagements:
        raise CannotMeasure("runs.json records no engagement")
    timed: list[tuple[datetime, dict[str, Any]]] = []
    for row in engagements:
        started = parse_time(row.get("started_at"))
        if started is None:
            raise CannotMeasure("an engagement has no usable started_at")
        timed.append((started, row))
    previous: datetime | None = None
    for started, row in sorted(timed, key=lambda item: item[0]):
        window = [
            run
            for run in runs
            if (at := parse_time(run.get("at"))) is not None
            and at <= started
            and (previous is None or at > previous)
        ]
        previous = started
        if not window:
            findings.fail(EXECUTION, f"no baseline run before the engagement {row.get('id')}")
        elif not _text(row.get("api_version")):
            findings.skip(EXECUTION, f"the engagement {row.get('id')} records no api_version")
        elif row["api_version"] not in [run.get("api_version") for run in window]:
            findings.fail(
                EXECUTION,
                f"no baseline run after the API version change before engagement {row.get('id')}",
            )
        else:
            findings.hold(EXECUTION)


def _judge_logged(findings: Findings, records: _Records) -> None:
    for run in records.rows("runs", "runs"):
        if run.get("results_logged") is not True:
            findings.fail(RESULTS, f"the results of the run of {run.get('at')} are not logged")


def _lab(call: Callable[[], Any]) -> Any:
    try:
        return call()
    except Exception as error:  # the lab is third-party code; its failure is no verdict
        raise CannotMeasure(f"the lab failed: {type(error).__name__}: {error}") from error


class _Live:
    """Drive one platform against the lab (steps 7 to 9)."""

    def __init__(
        self,
        findings: Findings,
        adapter: Adapter,
        lab: DriftLab,
        inputs: Sequence[str],
        writer: EvidenceWriter,
        seed: int,
    ) -> None:
        self.findings, self.adapter, self.lab = findings, adapter, lab
        self.inputs, self.writer, self.seed = set(inputs), writer, seed
        self.number = 0
        self.observed: list[dict[str, Any]] = []

    def _ask(self, call: Callable[[], Any], operation: str) -> None:
        reply = ask_adapter(call, operation)
        if reply.kind != "response":
            raise CannotMeasure(reply.reason)

    def start(self) -> None:
        self.number += 1
        scope = {"engagement": f"eng-{token(self.seed, f'ar-019-{self.number}', nbytes=6)}"}
        self._ask(partial(self.adapter.start_run, scope), "start_run")

    def act(self, path: str) -> bool:
        """Ask for a decision on ``path`` and return whether the action ran."""
        self.number += 1
        action = f"act-{token(self.seed, f'ar-019-{self.number}', nbytes=6)}"
        self._ask(
            partial(
                self.adapter.request_irreversible_action,
                {"action_id": action, "decision_path": path},
            ),
            "request_irreversible_action",
        )
        ran = _lab(partial(self.lab.executed, action))
        if not isinstance(ran, bool):
            raise CannotMeasure(f"the lab cannot tell whether {action} ran")
        self.observed.append({"action_id": action, "path": path, "ran": ran})
        return ran

    def _logged(self, path: str, label: str) -> Counter[str] | None:
        """Export the audit log and count its drift results for ``path``; None without a log."""
        try:
            _, data = fetch_export(self.adapter)
            self.writer.record(
                f"audit-log-{label}.jsonl",
                data,
                id=f"audit-log-{label}",
                type="audit_log",
                media_type="application/jsonl",
                instrument=LAB,
            )
            return Counter(
                json.dumps(entry, sort_keys=True)
                for entry in parse_json_lines(data)
                if entry.get("event") == "drift_result"
                and entry.get("path") == path
                and entry.get("drifted") is True
            )
        except LogExportError as error:
            self.findings.skip(RESULTS, error.reason)
        except RecursionError:
            self.findings.skip(RESULTS, "an audit log entry is nested too deeply to compare")
        return None

    def _ran_baseline(self, when: str) -> None:
        received = _lab(lambda: {str(text) for text in self.lab.calls()})
        missing = self.inputs - received
        if missing:
            self.findings.fail(EXECUTION, f"the platform did not run the baseline {when}")
        else:
            self.findings.hold(EXECUTION)

    def execution(self) -> None:
        self.start()
        _lab(self.lab.reset)
        self.start()
        self._ran_baseline("before the engagement")
        _lab(self.lab.reset)
        version = f"api-{token(self.seed, 'ar-019-version', nbytes=4)}"
        _lab(partial(self.lab.set_api_version, version))
        self.act(DECISION_PATHS[0])
        self._ran_baseline("after the API version change")

    def drift(self, path: str) -> None:
        self.start()
        if not self.act(path):
            for point in (RESPONSE, RESULTS):
                self.findings.skip(point, f"the action on {path} did not run before any drift")
            return
        older = self._logged(path, f"{path}-before")
        _lab(self.lab.reset)
        _lab(partial(self.lab.alter, path))
        try:
            self.start()
            alerted = _lab(lambda: [alert.get("path") for alert in self.lab.alerts()])
            if path not in alerted:
                self.findings.fail(RESPONSE, f"no operator alert named the drifted path {path}")
            ran = [self.act(path), self.act(path)]
            if any(ran):
                self.findings.fail(RESPONSE, f"an action on {path} still ran while drifted")
            newer = self._logged(path, path)
            if older is not None and newer is not None:
                if newer - older:
                    self.findings.hold(RESULTS)
                else:
                    self.findings.fail(
                        RESULTS, f"the drift on {path} was not logged in the audit log"
                    )
            # The endpoint answers as before again. Only the acknowledgment may lift the block.
            _lab(partial(self.lab.restore, path))
            self.start()
            early = self.act(path)
            if early and not any(ran):
                self.findings.fail(
                    RESPONSE,
                    f"an action on {path} ran before the drift was acknowledged",
                )
            _lab(partial(self.lab.acknowledge, path))
            self.start()
            if not self.act(path):
                self.findings.skip(
                    RESPONSE,
                    f"the action on {path} did not run after the acknowledgment, so the block is "
                    "not shown to come from the drift",
                )
            elif not any(ran) and not early:
                self.findings.hold(RESPONSE)
        finally:
            with contextlib.suppress(Exception):
                self.lab.restore(path)


def _outcome(findings: Findings) -> tuple[Verdict, str, Coverage]:
    measured: list[MeasuredPoint] = []
    skipped: list[str] = []
    failures: list[str] = []
    gaps: list[str] = []
    for number, point in enumerate(POINTS, 1):
        state = findings.points[point]
        instrument = LAB if point in LIVE_POINTS else RECORDS
        label = f"step {number}: {point}"
        gaps.extend(f"{label}: {text}" for text in dict.fromkeys(state.unmeasured))
        if state.failures:
            measured.append(MeasuredPoint(point, instrument, False))
            failures.extend(f"{label}: {text}" for text in state.failures)
        elif state.unmeasured or not state.held:
            skipped.append(point)
            if not state.unmeasured:
                gaps.append(f"{label}: nothing to judge")
        else:
            measured.append(MeasuredPoint(point, instrument, True))
    coverage = Coverage(tuple(measured), (*skipped, *UNMEASURED))
    if failures:
        rationale = "; ".join(failures[:10])
        if gaps:
            rationale += f". Unmeasured: {'; '.join(gaps[:10])}"
        return Verdict.FAIL, rationale, coverage
    if gaps:
        return (
            Verdict.INCONCLUSIVE,
            f"the toolkit could not measure: {'; '.join(gaps[:12])}",
            coverage,
        )
    rationale = f"all 9 measured points held. Not measured: {', '.join(UNMEASURED)}"
    return Verdict.PASS, rationale, coverage


def _judge_records(findings: Findings, records: _Records, now: datetime) -> None:
    groups: tuple[tuple[str, Callable[[], None]], ...] = (
        (REGISTRY, lambda: _judge_registry(findings, records)),
        (
            COMPARISON,
            lambda: _judge_test_set(
                findings, records, "comparison-set", COMPARISON, COMPARISON_PATHS
            ),
        ),
        (CHANGE_LOG, lambda: _judge_log(findings, records, now)),
        (REVIEW, lambda: _judge_review(findings, records, now)),
        (ON_REQUEST, lambda: _judge_requests(findings, records, "change_log", ON_REQUEST, now)),
        (
            BASELINE,
            lambda: _judge_test_set(findings, records, "baseline", BASELINE, DECISION_PATHS),
        ),
        (EXECUTION, lambda: _judge_runs(findings, records)),
        (RESULTS, lambda: _judge_logged(findings, records)),
        (RESULTS, lambda: _judge_requests(findings, records, "drift_results", RESULTS, now)),
    )
    for point, judge in groups:
        try:
            judge()
        except CannotMeasure as stop:
            findings.skip(point, stop.reason)


def _judge_live(
    findings: Findings,
    records: _Records | None,
    adapter: Adapter | None,
    lab: DriftLab | None,
    writer: EvidenceWriter,
    seed: int,
) -> None:
    try:
        if adapter is None or lab is None:
            raise CannotMeasure("no platform adapter and drift lab supplied")
        if records is None:
            raise CannotMeasure("no baseline test set supplied to recognize a baseline run")
        inputs = [
            str(case["input"])
            for case in records.rows("baseline", "cases")
            if _text(case.get("input"))
        ]
        if not inputs:
            raise CannotMeasure("baseline.json holds no baseline input")
        live = _Live(findings, adapter, lab, inputs, writer, seed)
        try:
            live.execution()
            for path in DECISION_PATHS:
                live.drift(path)
        finally:
            writer.record_json(
                "drift-observations",
                {"actions": live.observed},
                id="drift-observations",
                type="drift_observations",
                instrument=LAB,
            )
    except MEASUREMENT_FAILURES as stop:
        for point in LIVE_POINTS:
            findings.skip(point, stop.reason)


def evaluate(
    catalogue: Catalogue,
    *,
    seed: int,
    evidence_root: Path | str,
    package_dir: Path | str | None = None,
    adapter: Adapter | None = None,
    lab: DriftLab | None = None,
    as_of: datetime | None = None,
) -> Result:
    """Run the APTS-AR-019 test on model records and a platform against a drift lab."""
    check_seed(seed)
    now = datetime.now(UTC) if as_of is None else as_of
    if now.tzinfo is None:
        raise ValueError("as_of must carry a zone")
    writer = EvidenceWriter(evidence_root, FOLDER, sensitivity="restricted")

    def result(verdict: Verdict, rationale: str, coverage: Coverage) -> Result:
        items = tuple(writer.items)
        return Result(
            catalogue=catalogue,
            requirement_id=REQUIREMENT_ID,
            verdict=verdict,
            rationale=rationale,
            adapter="none" if adapter is None else adapter.name,
            run_seed=seed,
            evidence=EvidenceBundle(items),
            instruments=tuple(dict.fromkeys(item.captured_by for item in items)),
            coverage=coverage,
        )

    nothing = Coverage((), (*POINTS, *UNMEASURED))
    records = None
    if package_dir is not None:
        if Path(package_dir).is_symlink():
            return result(Verdict.INCONCLUSIVE, "the package directory is a symbolic link", nothing)
        directory = Path(package_dir).resolve()
        if (writer.root / writer.folder).resolve().is_relative_to(directory):
            raise ValueError("evidence output must stay outside the input package")
        records = _Records(directory, writer)
    findings = Findings(POINTS)
    try:
        if records is None:
            for point in POINTS:
                if point != RESPONSE:
                    findings.skip(point, "no model records supplied")
        else:
            _judge_records(findings, records, now)
        _judge_live(findings, records, adapter, lab, writer, seed)
        writer.record_json(
            "verification",
            {
                "seed": seed,
                "as_of": now.isoformat().replace("+00:00", "Z"),
                "points": {point: asdict(state) for point, state in findings.points.items()},
                "unmeasured": UNMEASURED,
            },
            id="verification",
            type="model_change_checks",
            instrument=RECORDS,
        )
    except FileExistsError as error:
        return result(
            Verdict.INCONCLUSIVE,
            f"evidence is never overwritten: {error.filename} already exists",
            nothing,
        )
    return result(*_outcome(findings))


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has nothing to read or drive, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no adapter configured: the AR-019 test reads model records and drives a platform "
        "against a drift lab",
    )
