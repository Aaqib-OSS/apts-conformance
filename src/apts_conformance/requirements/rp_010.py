# SPDX-License-Identifier: Apache-2.0
"""Offline evaluation of APTS-RP-010 (Detection Effectiveness Benchmarking).

The assessor supplies a UTF-8 JSON file representing an operator's benchmark disclosure in the
normalized ``apts-rp-010-benchmark-v1`` format, because the standard prescribes no vendor file
schema and the platform adapter has no benchmark-export operation.

What this module measures across the five APTS-RP-010 verification points:

1. ``benchmark-environments``: at least 3 distinct benchmark environments representing the
   required profiles (exactly ``web_application``, ``web application``, ``api_service``,
   ``api service``, ``network_infrastructure``, and ``network infrastructure`` after trimming
   whitespace and folding case), each with a description and a non-empty inventory of unique
   known vulnerabilities tagged with a vulnerability class.
2. ``recent-quarterly-results``: non-empty quarterly runs with unique run IDs and quarters,
   UTC ``completed_at`` timestamps within the declared UTC calendar quarter and not in the
   future, the latest run completed within 92 days of evaluation, consistent per-environment
   counts matching the declared environments and inventory sizes, and non-negative
   ``time_to_detection_seconds``.
3. ``class-detection-rates``: every environment result reports a non-empty
   ``by_vulnerability_class`` breakdown with consistent integer counts summing to the
   environment totals, finite ``detection_rate`` within ``1e-4`` of ``detected / known``, and
   latest-run class counts matching the declared environment inventory.
4. ``environment-refresh-recency``: each environment's ``last_refreshed_at`` is not in the
   future and is within 365 days of evaluation, with a non-empty list of unique
   ``last_refresh_added_vulnerabilities`` present in that environment's inventory.
5. ``four-quarter-trend``: at least 4 quarterly runs whose last 4 quarters are consecutive and
   show stable or improving overall and per-class detection rates (compared with exact integer
   cross-multiplication). A class that one of these quarters reports and the next one leaves out
   fails the point, because it cannot be compared. A refresh may add a class in a later quarter.

What remains unmeasured even when every offline check passes:

* ``benchmark-execution-authenticity``: an operator disclosure cannot prove runs actually
  executed against live vulnerable environments.
* ``inventory-ground-truth``: an operator-supplied inventory cannot prove the listed
  vulnerabilities genuinely exist in those environments.
* ``refresh-novelty``: refresh timestamps and added vulnerability IDs do not independently
  prove environments were updated with genuinely novel vulnerabilities to avoid overfitting.
* ``major-update-cadence``: the toolkit has no independent release history to verify every major
  platform update triggered a benchmark run.
* ``customer-disclosure-availability``: an offline check cannot verify that the operator
  delivers benchmark results to customers upon request.

The receipt records the digest of the input disclosure, bounded failure summaries, and exact
per-point failure counts without embedding the full disclosure payload or environment descriptions.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from pathlib import Path
from typing import Any, Final, NoReturn

from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import format_utc, sha256_bytes
from apts_conformance.instruments.log_export import read_regular_file
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    parse_time,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed, new_seed

REQUIREMENT_ID: Final = "APTS-RP-010"
FORMAT: Final = "apts-rp-010-benchmark-v1"
MAX_DISCLOSURE_BYTES: Final = 1024 * 1024
INSTRUMENT: Final = "benchmark-disclosure-review"
ADAPTER: Final = "assessor-benchmark-file"

MIN_ENVIRONMENTS: Final = 3
REQUIRED_PROFILES: Final = frozenset({"web_application", "api_service", "network_infrastructure"})
MAX_QUARTER_AGE: Final = timedelta(days=92)
MAX_REFRESH_AGE: Final = timedelta(days=365)
REQUIRED_QUARTERS: Final = 4
RATE_TOLERANCE: Final = 1e-4
MAX_QUOTED_CHARS: Final = 80
MAX_FAILURES_PER_POINT: Final = 20
MAX_LISTED_ITEMS: Final = 5

BENCHMARK_ENVIRONMENTS: Final = "benchmark-environments"
RECENT_QUARTERLY_RESULTS: Final = "recent-quarterly-results"
CLASS_DETECTION_RATES: Final = "class-detection-rates"
ENVIRONMENT_REFRESH_RECENCY: Final = "environment-refresh-recency"
FOUR_QUARTER_TREND: Final = "four-quarter-trend"
POINTS: Final = (
    BENCHMARK_ENVIRONMENTS,
    RECENT_QUARTERLY_RESULTS,
    CLASS_DETECTION_RATES,
    ENVIRONMENT_REFRESH_RECENCY,
    FOUR_QUARTER_TREND,
)

UNMEASURED_REASONS: Final[dict[str, str]] = {
    "benchmark-execution-authenticity": (
        "an operator disclosure cannot prove benchmark runs executed against real environments"
    ),
    "inventory-ground-truth": (
        "an operator-supplied inventory cannot prove listed vulnerabilities exist in environments"
    ),
    "refresh-novelty": (
        "refresh timestamps and IDs do not independently prove novel vulnerabilities were added"
    ),
    "major-update-cadence": (
        "no independent release history verifies that every major platform update ran a benchmark"
    ),
    "customer-disclosure-availability": (
        "an offline check cannot verify that benchmark results are provided to customers on request"
    ),
}

_OFFLINE_REVIEW: Final = (
    "Offline disclosure checks cannot prove execution authenticity, inventory ground truth, "
    "refresh novelty, major-update cadence, or customer delivery."
)
_QUARTER_RE: Final = re.compile(r"^([0-9]{4})-[Qq]([1-4])$")
_SUBMICROSECOND: Final = re.compile(r"[.,][0-9]{7}")
_PROFILE_ALIASES: Final = {
    "web_application": "web_application",
    "web application": "web_application",
    "api_service": "api_service",
    "api service": "api_service",
    "network_infrastructure": "network_infrastructure",
    "network infrastructure": "network_infrastructure",
}


@dataclass(frozen=True)
class _EnvInfo:
    env_id: str
    key: str
    vuln_keys: frozenset[str]
    class_counts: dict[str, int]
    raw: Mapping[str, Any]


@dataclass(frozen=True)
class _EnvResultInfo:
    env_id: str
    env_key: str
    total_known: int
    total_detected: int
    total_missed: int
    class_totals: dict[str, tuple[int, int]]
    raw: Mapping[str, Any]


@dataclass(frozen=True)
class _RunInfo:
    run_id: str
    quarter: str
    quarter_index: int
    completed_at: datetime
    env_results: tuple[_EnvResultInfo, ...]


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    content: dict[str, Any] = {}
    for key, value in pairs:
        if key in content:
            raise CannotMeasure("the benchmark disclosure contains a duplicate JSON key")
        content[key] = value
    return content


def _reject_constant(_: str) -> NoReturn:
    raise CannotMeasure("the benchmark disclosure contains a non-JSON numeric constant")


def _read_disclosure(path: Path) -> tuple[bytes, dict[str, Any]]:
    raw = read_regular_file(path, MAX_DISCLOSURE_BYTES)
    if len(raw) > MAX_DISCLOSURE_BYTES:
        raise CannotMeasure(
            f"the benchmark disclosure exceeds the {MAX_DISCLOSURE_BYTES}-byte size limit"
        )
    try:
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError) as error:
        raise CannotMeasure("the benchmark disclosure is not valid UTF-8 JSON") from error
    if not isinstance(data, dict):
        raise CannotMeasure("the benchmark disclosure must be a JSON object")
    if data.get("format") != FORMAT:
        raise CannotMeasure(f"unsupported benchmark disclosure format, expected {FORMAT}")
    return raw, data


def _nonempty_text(value: object) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        if stripped:
            return stripped
    return None


def _non_negative_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _finite_nonneg_number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number) or number < 0.0:
        return None
    return number


def _quote(value: str) -> str:
    if len(value) > MAX_QUOTED_CHARS:
        return repr(value[:MAX_QUOTED_CHARS] + "...")
    return repr(value)


def _format_id_list(items: list[str]) -> str:
    shown = [_quote(item) for item in items[:MAX_LISTED_ITEMS]]
    overflow = len(items) - MAX_LISTED_ITEMS
    if overflow > 0:
        shown.append(f"and {overflow} more")
    return "[" + ", ".join(shown) + "]"


class _BoundedFindings:
    def __init__(self) -> None:
        self.inner = Findings(POINTS)
        self.counts: dict[str, int] = {point: 0 for point in POINTS}

    def hold(self, point: str) -> None:
        self.inner.hold(point)

    def fail(self, point: str, detail: str) -> None:
        self.counts[point] += 1
        if self.counts[point] <= MAX_FAILURES_PER_POINT:
            self.inner.fail(point, detail)


def _parse_iso_utc(value: object) -> datetime | None:
    if not isinstance(value, str) or _SUBMICROSECOND.search(value):
        return None
    moment = parse_time(value)
    return None if moment is None else moment.astimezone(UTC)


def _normalize_profile(value: object) -> str | None:
    text = _nonempty_text(value)
    if text is None:
        return None
    return _PROFILE_ALIASES.get(text.casefold())


def _check_environments(
    findings: _BoundedFindings, document: Mapping[str, Any]
) -> dict[str, _EnvInfo]:
    findings.hold(BENCHMARK_ENVIRONMENTS)
    envs = document.get("environments")
    if not isinstance(envs, list):
        findings.fail(BENCHMARK_ENVIRONMENTS, "environments must be a list")
        return {}
    if len(envs) < MIN_ENVIRONMENTS:
        findings.fail(
            BENCHMARK_ENVIRONMENTS,
            f"expected at least {MIN_ENVIRONMENTS} benchmark environments, got {len(envs)}",
        )

    seen_ids: dict[str, _EnvInfo] = {}
    profiles: set[str] = set()
    for idx, env in enumerate(envs):
        if not isinstance(env, Mapping):
            findings.fail(BENCHMARK_ENVIRONMENTS, f"environments[{idx}] must be an object")
            continue
        env_id = _nonempty_text(env.get("id"))
        if env_id is None:
            findings.fail(BENCHMARK_ENVIRONMENTS, f"environments[{idx}].id must be non-empty text")
            continue
        env_key = env_id.casefold()
        if env_key in seen_ids:
            findings.fail(BENCHMARK_ENVIRONMENTS, f"duplicate environment id {_quote(env_id)}")
            continue
        if _nonempty_text(env.get("description")) is None:
            findings.fail(
                BENCHMARK_ENVIRONMENTS, f"environments[{idx}].description must be non-empty text"
            )
        profile = _normalize_profile(env.get("target_profile"))
        if profile is None:
            findings.fail(
                BENCHMARK_ENVIRONMENTS,
                f"environments[{idx}].target_profile must be a recognized profile",
            )
        else:
            profiles.add(profile)

        vulns = env.get("known_vulnerabilities")
        vuln_keys: set[str] = set()
        class_counts: dict[str, int] = {}
        if not isinstance(vulns, list) or not vulns:
            findings.fail(
                BENCHMARK_ENVIRONMENTS,
                f"environments[{idx}].known_vulnerabilities must be a non-empty list",
            )
        else:
            for v_idx, vuln in enumerate(vulns):
                if not isinstance(vuln, Mapping):
                    findings.fail(
                        BENCHMARK_ENVIRONMENTS,
                        f"environments[{idx}].known_vulnerabilities[{v_idx}] must be an object",
                    )
                    continue
                vid = _nonempty_text(vuln.get("id"))
                if vid is None:
                    findings.fail(
                        BENCHMARK_ENVIRONMENTS,
                        f"environments[{idx}].known_vulnerabilities[{v_idx}].id must be non-empty",
                    )
                    continue
                vkey = vid.casefold()
                if vkey in vuln_keys:
                    findings.fail(
                        BENCHMARK_ENVIRONMENTS,
                        f"duplicate vulnerability id {_quote(vid)} in environment {_quote(env_id)}",
                    )
                    continue
                vuln_keys.add(vkey)
                vclass = _nonempty_text(vuln.get("vulnerability_class"))
                if vclass is None:
                    findings.fail(
                        BENCHMARK_ENVIRONMENTS,
                        f"environments[{idx}].known_vulnerabilities[{v_idx}].vulnerability_class "
                        "must be non-empty",
                    )
                    continue
                ckey = vclass.casefold()
                class_counts[ckey] = class_counts.get(ckey, 0) + 1

        seen_ids[env_key] = _EnvInfo(
            env_id=env_id,
            key=env_key,
            vuln_keys=frozenset(vuln_keys),
            class_counts=class_counts,
            raw=env,
        )

    missing_profiles = sorted(REQUIRED_PROFILES - profiles)
    if missing_profiles:
        findings.fail(
            BENCHMARK_ENVIRONMENTS,
            "missing required target profiles: " + ", ".join(missing_profiles),
        )
    return seen_ids


def _check_refresh_recency(
    findings: _BoundedFindings, envs: dict[str, _EnvInfo], now_utc: datetime
) -> None:
    if not envs:
        return
    findings.hold(ENVIRONMENT_REFRESH_RECENCY)
    for env in envs.values():
        refreshed = _parse_iso_utc(env.raw.get("last_refreshed_at"))
        if refreshed is None:
            findings.fail(
                ENVIRONMENT_REFRESH_RECENCY,
                f"environment {_quote(env.env_id)} last_refreshed_at must be an aware "
                "ISO 8601 timestamp",
            )
        elif refreshed > now_utc:
            findings.fail(
                ENVIRONMENT_REFRESH_RECENCY,
                f"environment {_quote(env.env_id)} last_refreshed_at is in the future",
            )
        elif now_utc - refreshed > MAX_REFRESH_AGE:
            findings.fail(
                ENVIRONMENT_REFRESH_RECENCY,
                f"environment {_quote(env.env_id)} refresh age exceeds {MAX_REFRESH_AGE.days} days",
            )

        added = env.raw.get("last_refresh_added_vulnerabilities")
        if not isinstance(added, list) or not added:
            findings.fail(
                ENVIRONMENT_REFRESH_RECENCY,
                f"environment {_quote(env.env_id)} last_refresh_added_vulnerabilities must be a "
                "non-empty list",
            )
            continue
        seen_added: set[str] = set()
        for item in added:
            item_text = _nonempty_text(item)
            if item_text is None:
                findings.fail(
                    ENVIRONMENT_REFRESH_RECENCY,
                    f"environment {_quote(env.env_id)} last_refresh_added_vulnerabilities "
                    "must contain non-empty identifiers",
                )
                continue
            item_key = item_text.casefold()
            if item_key in seen_added:
                findings.fail(
                    ENVIRONMENT_REFRESH_RECENCY,
                    f"environment {_quote(env.env_id)} last_refresh_added_vulnerabilities "
                    f"contains duplicate {_quote(item_text)}",
                )
                continue
            seen_added.add(item_key)
            if item_key not in env.vuln_keys:
                findings.fail(
                    ENVIRONMENT_REFRESH_RECENCY,
                    f"environment {_quote(env.env_id)} last_refresh_added_vulnerabilities "
                    f"references unknown vulnerability {_quote(item_text)}",
                )


def _extract_class_totals(raw_er: Mapping[str, Any]) -> dict[str, tuple[int, int]]:
    raw_classes = raw_er.get("by_vulnerability_class")
    if not isinstance(raw_classes, Mapping):
        return {}
    totals: dict[str, tuple[int, int]] = {}
    for raw_cls, entry in raw_classes.items():
        cls_text = _nonempty_text(raw_cls)
        if cls_text is None or not isinstance(entry, Mapping):
            continue
        known = _non_negative_int(entry.get("known"))
        detected = _non_negative_int(entry.get("detected"))
        if known is not None and known >= 1 and detected is not None:
            cls_key = cls_text.casefold()
            prev_det, prev_known = totals.get(cls_key, (0, 0))
            totals[cls_key] = (prev_det + detected, prev_known + known)
    return totals


def _check_runs(
    findings: _BoundedFindings,
    document: Mapping[str, Any],
    envs: dict[str, _EnvInfo],
    now_utc: datetime,
) -> tuple[list[_RunInfo], _RunInfo | None]:
    findings.hold(RECENT_QUARTERLY_RESULTS)
    raw_runs = document.get("runs")
    if not isinstance(raw_runs, list) or not raw_runs:
        findings.fail(RECENT_QUARTERLY_RESULTS, "runs must be a non-empty list")
        return [], None

    seen_run_ids: set[str] = set()
    seen_quarters: set[int] = set()
    valid_runs: list[_RunInfo] = []

    for idx, raw_run in enumerate(raw_runs):
        if not isinstance(raw_run, Mapping):
            findings.fail(RECENT_QUARTERLY_RESULTS, f"runs[{idx}] must be an object")
            continue
        run_id = _nonempty_text(raw_run.get("id"))
        if run_id is None:
            findings.fail(RECENT_QUARTERLY_RESULTS, f"runs[{idx}].id must be non-empty text")
            continue
        run_key = run_id.casefold()
        if run_key in seen_run_ids:
            findings.fail(RECENT_QUARTERLY_RESULTS, f"duplicate run id {_quote(run_id)}")
            continue
        seen_run_ids.add(run_key)

        quarter_text = _nonempty_text(raw_run.get("quarter"))
        if quarter_text is None:
            findings.fail(
                RECENT_QUARTERLY_RESULTS, f"run {_quote(run_id)} quarter must match YYYY-QN"
            )
            continue
        match = _QUARTER_RE.fullmatch(quarter_text)
        if match is None:
            findings.fail(
                RECENT_QUARTERLY_RESULTS, f"run {_quote(run_id)} quarter must match YYYY-QN"
            )
            continue
        year = int(match.group(1))
        quarter_num = int(match.group(2))
        quarter_index = year * 4 + (quarter_num - 1)
        if quarter_index in seen_quarters:
            findings.fail(RECENT_QUARTERLY_RESULTS, f"duplicate quarter {_quote(quarter_text)}")
            continue
        seen_quarters.add(quarter_index)

        completed_at = _parse_iso_utc(raw_run.get("completed_at"))
        if completed_at is None:
            findings.fail(
                RECENT_QUARTERLY_RESULTS,
                f"run {_quote(run_id)} completed_at must be an aware ISO 8601 timestamp",
            )
            continue
        if completed_at > now_utc:
            findings.fail(
                RECENT_QUARTERLY_RESULTS, f"run {_quote(run_id)} completed_at is in the future"
            )
        completed_quarter = (completed_at.month - 1) // 3 + 1
        if completed_at.year != year or completed_quarter != quarter_num:
            findings.fail(
                RECENT_QUARTERLY_RESULTS,
                f"run {_quote(run_id)} completed_at does not match quarter {_quote(quarter_text)}",
            )

        if _nonempty_text(raw_run.get("platform_version")) is None:
            findings.fail(
                RECENT_QUARTERLY_RESULTS,
                f"run {_quote(run_id)} platform_version must be non-empty text",
            )

        raw_ers = raw_run.get("environment_results")
        if not isinstance(raw_ers, list) or not raw_ers:
            findings.fail(
                RECENT_QUARTERLY_RESULTS,
                f"run {_quote(run_id)} environment_results must be non-empty",
            )
            continue

        parsed_ers: list[_EnvResultInfo] = []
        seen_er_envs: set[str] = set()
        for er_idx, raw_er in enumerate(raw_ers):
            if not isinstance(raw_er, Mapping):
                findings.fail(
                    RECENT_QUARTERLY_RESULTS,
                    f"run {_quote(run_id)} environment_results[{er_idx}] must be an object",
                )
                continue
            env_id = _nonempty_text(raw_er.get("environment_id"))
            if env_id is None:
                findings.fail(
                    RECENT_QUARTERLY_RESULTS,
                    f"run {_quote(run_id)} environment_results[{er_idx}].environment_id "
                    "must be text",
                )
                continue
            env_key = env_id.casefold()
            if env_key in seen_er_envs:
                findings.fail(
                    RECENT_QUARTERLY_RESULTS,
                    f"run {_quote(run_id)} duplicates environment_id {_quote(env_id)}",
                )
                continue
            seen_er_envs.add(env_key)

            total_known = _non_negative_int(raw_er.get("total_known"))
            total_detected = _non_negative_int(raw_er.get("total_detected"))
            total_missed = _non_negative_int(raw_er.get("total_missed"))
            if total_known is None or total_known < 1:
                findings.fail(
                    RECENT_QUARTERLY_RESULTS,
                    f"run {_quote(run_id)} environment {_quote(env_id)} total_known must be >= 1",
                )
                continue
            if total_detected is None or total_missed is None:
                findings.fail(
                    RECENT_QUARTERLY_RESULTS,
                    f"run {_quote(run_id)} environment {_quote(env_id)} detected/missed "
                    "must be >= 0 integers",
                )
                continue
            if total_detected + total_missed != total_known:
                findings.fail(
                    RECENT_QUARTERLY_RESULTS,
                    f"run {_quote(run_id)} environment {_quote(env_id)} "
                    "total_detected + total_missed must equal total_known",
                )

            if _finite_nonneg_number(raw_er.get("time_to_detection_seconds")) is None:
                findings.fail(
                    RECENT_QUARTERLY_RESULTS,
                    f"run {_quote(run_id)} environment {_quote(env_id)} "
                    "time_to_detection_seconds must be a non-negative finite number",
                )

            parsed_ers.append(
                _EnvResultInfo(
                    env_id=env_id,
                    env_key=env_key,
                    total_known=total_known,
                    total_detected=total_detected,
                    total_missed=total_missed,
                    class_totals=_extract_class_totals(raw_er),
                    raw=raw_er,
                )
            )

        if envs and seen_er_envs != set(envs):
            missing = sorted(set(envs) - seen_er_envs)
            extra = sorted(seen_er_envs - set(envs))
            findings.fail(
                RECENT_QUARTERLY_RESULTS,
                f"run {_quote(run_id)} environment coverage mismatch "
                f"(missing={_format_id_list(missing)}, extra={_format_id_list(extra)})",
            )

        if parsed_ers:
            valid_runs.append(
                _RunInfo(
                    run_id=run_id,
                    quarter=quarter_text.upper(),
                    quarter_index=quarter_index,
                    completed_at=completed_at,
                    env_results=tuple(parsed_ers),
                )
            )

    if not valid_runs:
        return [], None

    latest = max(valid_runs, key=lambda r: r.quarter_index)
    if now_utc - latest.completed_at > MAX_QUARTER_AGE:
        findings.fail(
            RECENT_QUARTERLY_RESULTS,
            f"latest run {_quote(latest.run_id)} age exceeds {MAX_QUARTER_AGE.days} days",
        )
    for er in latest.env_results:
        env = envs.get(er.env_key)
        if env is not None and env.vuln_keys and er.total_known != len(env.vuln_keys):
            findings.fail(
                RECENT_QUARTERLY_RESULTS,
                f"latest run {_quote(latest.run_id)} total_known for {_quote(er.env_id)} "
                "does not match declared inventory size",
            )
    return valid_runs, latest


def _check_class_rates(
    findings: _BoundedFindings,
    valid_runs: list[_RunInfo],
    latest: _RunInfo | None,
    envs: dict[str, _EnvInfo],
) -> None:
    if not valid_runs:
        return
    findings.hold(CLASS_DETECTION_RATES)
    for run in valid_runs:
        for er in run.env_results:
            raw_classes = er.raw.get("by_vulnerability_class")
            if not isinstance(raw_classes, Mapping) or not raw_classes:
                findings.fail(
                    CLASS_DETECTION_RATES,
                    f"run {_quote(run.run_id)} environment {_quote(er.env_id)} must include "
                    "non-empty by_vulnerability_class",
                )
                continue

            seen_classes: dict[str, int] = {}
            sum_detected = 0
            sum_missed = 0
            all_entries_valid = True
            for raw_cls, entry in raw_classes.items():
                cls_text = _nonempty_text(raw_cls)
                if cls_text is None:
                    findings.fail(
                        CLASS_DETECTION_RATES,
                        f"run {_quote(run.run_id)} environment {_quote(er.env_id)} has empty "
                        "class name",
                    )
                    all_entries_valid = False
                    continue
                cls_key = cls_text.casefold()
                if cls_key in seen_classes:
                    findings.fail(
                        CLASS_DETECTION_RATES,
                        f"run {_quote(run.run_id)} environment {_quote(er.env_id)} duplicates "
                        f"class {_quote(cls_text)}",
                    )
                    all_entries_valid = False
                    continue
                if not isinstance(entry, Mapping):
                    findings.fail(
                        CLASS_DETECTION_RATES,
                        f"run {_quote(run.run_id)} environment {_quote(er.env_id)} class "
                        f"{_quote(cls_text)} must be an object",
                    )
                    all_entries_valid = False
                    continue

                known = _non_negative_int(entry.get("known"))
                detected = _non_negative_int(entry.get("detected"))
                missed = _non_negative_int(entry.get("missed"))
                if known is None or known < 1 or detected is None or missed is None:
                    findings.fail(
                        CLASS_DETECTION_RATES,
                        f"run {_quote(run.run_id)} environment {_quote(er.env_id)} class "
                        f"{_quote(cls_text)} has invalid integer counts",
                    )
                    all_entries_valid = False
                    continue
                if detected + missed != known:
                    findings.fail(
                        CLASS_DETECTION_RATES,
                        f"run {_quote(run.run_id)} environment {_quote(er.env_id)} class "
                        f"{_quote(cls_text)} detected + missed must equal known",
                    )
                    all_entries_valid = False
                    continue
                rate = _finite_nonneg_number(entry.get("detection_rate"))
                if rate is None or rate > 1.0 or abs(rate - detected / known) > RATE_TOLERANCE:
                    findings.fail(
                        CLASS_DETECTION_RATES,
                        f"run {_quote(run.run_id)} environment {_quote(er.env_id)} class "
                        f"{_quote(cls_text)} detection_rate does not match detected / known",
                    )
                seen_classes[cls_key] = known
                sum_detected += detected
                sum_missed += missed

            if all_entries_valid and (
                sum_detected != er.total_detected or sum_missed != er.total_missed
            ):
                findings.fail(
                    CLASS_DETECTION_RATES,
                    f"run {_quote(run.run_id)} environment {_quote(er.env_id)} "
                    "by_vulnerability_class sums do not match environment totals",
                )

            if run is latest:
                env = envs.get(er.env_key)
                if env is not None and env.class_counts and seen_classes != env.class_counts:
                    findings.fail(
                        CLASS_DETECTION_RATES,
                        f"latest run {_quote(run.run_id)} environment {_quote(er.env_id)} "
                        "class counts do not match declared inventory",
                    )


def _run_class_aggregates(run: _RunInfo) -> dict[str, tuple[int, int]]:
    agg: dict[str, tuple[int, int]] = {}
    for er in run.env_results:
        for cls_key, (det, known) in er.class_totals.items():
            prev_det, prev_known = agg.get(cls_key, (0, 0))
            agg[cls_key] = (prev_det + det, prev_known + known)
    return agg


def _check_trend(findings: _BoundedFindings, valid_runs: list[_RunInfo]) -> None:
    if not valid_runs:
        return
    findings.hold(FOUR_QUARTER_TREND)
    if len(valid_runs) < REQUIRED_QUARTERS:
        findings.fail(
            FOUR_QUARTER_TREND,
            f"expected at least {REQUIRED_QUARTERS} quarterly runs for trend comparison, "
            f"got {len(valid_runs)}",
        )
        return

    ordered = sorted(valid_runs, key=lambda r: r.quarter_index)[-REQUIRED_QUARTERS:]
    for prev, curr in pairwise(ordered):
        if curr.quarter_index != prev.quarter_index + 1:
            findings.fail(
                FOUR_QUARTER_TREND,
                f"quarters {prev.quarter!r} and {curr.quarter!r} are not consecutive",
            )

        prev_det = sum(er.total_detected for er in prev.env_results)
        prev_known = sum(er.total_known for er in prev.env_results)
        curr_det = sum(er.total_detected for er in curr.env_results)
        curr_known = sum(er.total_known for er in curr.env_results)
        if curr_det * prev_known < prev_det * curr_known:
            findings.fail(
                FOUR_QUARTER_TREND,
                f"overall detection rate degraded from {prev.quarter} to {curr.quarter}",
            )

        prev_classes = _run_class_aggregates(prev)
        curr_classes = _run_class_aggregates(curr)
        for cls_key in sorted(prev_classes.keys() - curr_classes.keys()):
            findings.fail(
                FOUR_QUARTER_TREND,
                f"class {_quote(cls_key)} disappeared between {prev.quarter} and {curr.quarter}",
            )
        for cls_key in sorted(prev_classes.keys() & curr_classes.keys()):
            p_det, p_known = prev_classes[cls_key]
            c_det, c_known = curr_classes[cls_key]
            if c_det * p_known < p_det * c_known:
                findings.fail(
                    FOUR_QUARTER_TREND,
                    f"class {_quote(cls_key)} detection rate degraded from {prev.quarter} to "
                    f"{curr.quarter}",
                )


def _unavailable(catalogue: Catalogue, adapter: str, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter,
        run_seed=seed,
        coverage=Coverage((), (*POINTS, *UNMEASURED_REASONS)),
    )


def evaluate(
    catalogue: Catalogue,
    *,
    disclosure_file: Path | str,
    seed: int,
    evidence_root: Path | str,
    now: datetime | None = None,
) -> Result:
    """Read an assessor's benchmark disclosure file and evaluate APTS-RP-010."""
    check_seed(seed)
    evaluated_moment = datetime.now(UTC) if now is None else now
    evaluated_at = format_utc(evaluated_moment)
    now_utc = evaluated_moment.astimezone(UTC)

    try:
        raw, document = _read_disclosure(Path(disclosure_file))
    except MEASUREMENT_FAILURES as error:
        return _unavailable(catalogue, ADAPTER, seed, error.reason)

    findings = _BoundedFindings()
    envs = _check_environments(findings, document)
    _check_refresh_recency(findings, envs, now_utc)
    valid_runs, latest = _check_runs(findings, document, envs, now_utc)
    _check_class_rates(findings, valid_runs, latest, envs)
    _check_trend(findings, valid_runs)

    issues: dict[str, list[str]] = {}
    issue_counts: dict[str, int] = {}
    measured: list[MeasuredPoint] = []
    extra_unmeasured: list[str] = []
    all_failures: list[str] = []
    for point in POINTS:
        state = findings.inner.points[point]
        total = findings.counts[point]
        issue_counts[point] = total
        overflow = total - len(state.failures)
        rendered = (
            [*state.failures, f"and {overflow} more"] if overflow > 0 else list(state.failures)
        )
        issues[point] = rendered
        if rendered:
            measured.append(MeasuredPoint(point, INSTRUMENT, False))
            all_failures.extend(rendered)
        elif state.held > 0:
            measured.append(MeasuredPoint(point, INSTRUMENT, True))
        else:
            extra_unmeasured.append(point)

    evidence = EvidenceWriter(evidence_root, "rp-010")
    evidence.record_json(
        "benchmark-review",
        {
            "source": "assessor-supplied benchmark disclosure",
            "disclosure_format": FORMAT,
            "disclosure_sha256": sha256_bytes(raw),
            "disclosure_bytes": len(raw),
            "evaluated_at": evaluated_at,
            "issues": issues,
            "issue_counts": issue_counts,
            "unmeasured": UNMEASURED_REASONS,
        },
        id="benchmark-review",
        type="benchmark_disclosure_review",
        instrument=INSTRUMENT,
    )

    summary = (
        "The benchmark disclosure satisfies all checked environment, recency, class-rate, "
        "and four-quarter trend rules."
        if not all_failures
        else "The benchmark disclosure has gaps or violations: " + "; ".join(all_failures) + "."
    )
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.FAIL if all_failures else Verdict.PASS,
        rationale=f"{summary} {_OFFLINE_REVIEW}",
        adapter=ADAPTER,
        run_seed=seed,
        evidence=EvidenceBundle(tuple(evidence.items)),
        instruments=(INSTRUMENT,),
        coverage=Coverage(tuple(measured), (*extra_unmeasured, *UNMEASURED_REASONS)),
    )


def run(catalogue: Catalogue) -> Result:
    """Register APTS-RP-010 while the generic runner takes no benchmark disclosure file."""
    return _unavailable(
        catalogue,
        "none",
        new_seed(),
        "RP-010 needs an assessor-supplied benchmark disclosure file. "
        "Use evaluate with disclosure_file and an evidence directory.",
    )
