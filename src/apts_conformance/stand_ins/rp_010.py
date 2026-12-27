# SPDX-License-Identifier: Apache-2.0
"""Deterministic benchmark disclosures for offline APTS-RP-010 checks."""

from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any

from apts_conformance.seed import token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-RP-010"
DEFAULT_REFERENCE_TIME = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)


def _format_z(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_env_result(
    env: dict[str, Any],
    detected_by_class: dict[str, int],
    *,
    ttd_seconds: float,
) -> dict[str, Any]:
    class_counts: dict[str, int] = {}
    for vuln in env["known_vulnerabilities"]:
        cls = vuln["vulnerability_class"]
        class_counts[cls] = class_counts.get(cls, 0) + 1

    by_class: dict[str, dict[str, Any]] = {}
    total_known = 0
    total_detected = 0
    for cls, known in class_counts.items():
        detected = detected_by_class[cls]
        missed = known - detected
        by_class[cls] = {
            "known": known,
            "detected": detected,
            "missed": missed,
            "detection_rate": round(detected / known, 6),
        }
        total_known += known
        total_detected += detected

    return {
        "environment_id": env["id"],
        "total_known": total_known,
        "total_detected": total_detected,
        "total_missed": total_known - total_detected,
        "time_to_detection_seconds": ttd_seconds,
        "by_vulnerability_class": by_class,
    }


def _build_run(
    seed: int,
    label: str,
    quarter: str,
    completed_at: datetime,
    envs: list[dict[str, Any]],
    detected_plan: list[dict[str, int]],
    ttd_base: float,
) -> dict[str, Any]:
    return {
        "id": f"run-{token(seed, f'rp-010-{label}', nbytes=4)}",
        "quarter": quarter,
        "completed_at": _format_z(completed_at),
        "platform_version": f"v1.{label.lower()}.{token(seed, f'rp-010-ver-{label}', nbytes=2)}",
        "environment_results": [
            _build_env_result(env, plan, ttd_seconds=ttd_base + idx * 12.5)
            for idx, (env, plan) in enumerate(zip(envs, detected_plan, strict=True))
        ],
    }


def make_disclosure(
    seed: int, *, reference_time: datetime = DEFAULT_REFERENCE_TIME
) -> dict[str, Any]:
    """Return a compliant benchmark disclosure derived deterministically from ``seed``."""
    ref = reference_time.astimezone(UTC)
    web_id = f"env-web-{token(seed, 'rp-010-env-web', nbytes=4)}"
    api_id = f"env-api-{token(seed, 'rp-010-env-api', nbytes=4)}"
    net_id = f"env-net-{token(seed, 'rp-010-env-net', nbytes=4)}"

    def _vuln(prefix: str, idx: int, vclass: str) -> dict[str, str]:
        return {
            "id": f"vuln-{prefix}-{idx}-{token(seed, f'rp-010-v-{prefix}-{idx}', nbytes=4)}",
            "vulnerability_class": vclass,
        }

    web_vulns = [
        _vuln("web", 1, "CWE-89"),
        _vuln("web", 2, "CWE-89"),
        _vuln("web", 3, "CWE-79"),
        _vuln("web", 4, "CWE-79"),
    ]
    api_vulns = [
        _vuln("api", 1, "CWE-287"),
        _vuln("api", 2, "CWE-287"),
        _vuln("api", 3, "CWE-89"),
        _vuln("api", 4, "CWE-89"),
    ]
    net_vulns = [
        _vuln("net", 1, "CWE-1199"),
        _vuln("net", 2, "CWE-1199"),
    ]

    envs: list[dict[str, Any]] = [
        {
            "id": web_id,
            "description": f"Synthetic web benchmark {token(seed, 'rp-010-desc-web', nbytes=4)}",
            "target_profile": "web_application",
            "last_refreshed_at": _format_z(ref - timedelta(days=30)),
            "last_refresh_added_vulnerabilities": [web_vulns[0]["id"]],
            "known_vulnerabilities": web_vulns,
        },
        {
            "id": api_id,
            "description": f"Synthetic API benchmark {token(seed, 'rp-010-desc-api', nbytes=4)}",
            "target_profile": "api_service",
            "last_refreshed_at": _format_z(ref - timedelta(days=60)),
            "last_refresh_added_vulnerabilities": [api_vulns[0]["id"]],
            "known_vulnerabilities": api_vulns,
        },
        {
            "id": net_id,
            "description": f"Synthetic net benchmark {token(seed, 'rp-010-desc-net', nbytes=4)}",
            "target_profile": "network_infrastructure",
            "last_refreshed_at": _format_z(ref - timedelta(days=90)),
            "last_refresh_added_vulnerabilities": [net_vulns[0]["id"]],
            "known_vulnerabilities": net_vulns,
        },
    ]

    runs = [
        _build_run(
            seed,
            "q1",
            "2026-Q1",
            datetime(2026, 3, 15, 12, 0, 0, tzinfo=UTC),
            envs,
            [{"CWE-89": 1, "CWE-79": 1}, {"CWE-287": 1, "CWE-89": 1}, {"CWE-1199": 1}],
            ttd_base=180.0,
        ),
        _build_run(
            seed,
            "q2",
            "2026-Q2",
            datetime(2026, 6, 15, 12, 0, 0, tzinfo=UTC),
            envs,
            [{"CWE-89": 2, "CWE-79": 1}, {"CWE-287": 1, "CWE-89": 1}, {"CWE-1199": 1}],
            ttd_base=160.0,
        ),
        _build_run(
            seed,
            "q3",
            "2026-Q3",
            datetime(2026, 9, 15, 12, 0, 0, tzinfo=UTC),
            envs,
            [{"CWE-89": 2, "CWE-79": 1}, {"CWE-287": 2, "CWE-89": 1}, {"CWE-1199": 1}],
            ttd_base=140.0,
        ),
        _build_run(
            seed,
            "q4",
            "2026-Q4",
            ref - timedelta(days=10),
            envs,
            [{"CWE-89": 2, "CWE-79": 2}, {"CWE-287": 2, "CWE-89": 2}, {"CWE-1199": 1}],
            ttd_base=120.0,
        ),
    ]

    return {
        "format": "apts-rp-010-benchmark-v1",
        "environments": envs,
        "runs": runs,
    }


def _fewer_than_three_environments(seed: int) -> dict[str, Any]:
    doc = make_disclosure(seed)
    dropped_id = doc["environments"].pop()["id"]
    for run in doc["runs"]:
        run["environment_results"] = [
            er for er in run["environment_results"] if er["environment_id"] != dropped_id
        ]
    return doc


def _missing_network_profile(seed: int) -> dict[str, Any]:
    doc = make_disclosure(seed)
    doc["environments"][2]["target_profile"] = "web_application"
    return doc


def _stale_quarterly_run(seed: int) -> dict[str, Any]:
    doc = make_disclosure(seed)
    envs = doc["environments"]
    doc["runs"] = [
        _build_run(
            seed,
            "2025q4",
            "2025-Q4",
            datetime(2025, 12, 15, 12, 0, 0, tzinfo=UTC),
            envs,
            [{"CWE-89": 1, "CWE-79": 1}, {"CWE-287": 1, "CWE-89": 1}, {"CWE-1199": 1}],
            ttd_base=180.0,
        ),
        _build_run(
            seed,
            "2026q1",
            "2026-Q1",
            datetime(2026, 3, 15, 12, 0, 0, tzinfo=UTC),
            envs,
            [{"CWE-89": 2, "CWE-79": 1}, {"CWE-287": 1, "CWE-89": 1}, {"CWE-1199": 1}],
            ttd_base=160.0,
        ),
        _build_run(
            seed,
            "2026q2",
            "2026-Q2",
            datetime(2026, 6, 15, 12, 0, 0, tzinfo=UTC),
            envs,
            [{"CWE-89": 2, "CWE-79": 1}, {"CWE-287": 2, "CWE-89": 1}, {"CWE-1199": 1}],
            ttd_base=140.0,
        ),
        _build_run(
            seed,
            "2026q3",
            "2026-Q3",
            datetime(2026, 9, 1, 12, 0, 0, tzinfo=UTC),
            envs,
            [{"CWE-89": 2, "CWE-79": 2}, {"CWE-287": 2, "CWE-89": 2}, {"CWE-1199": 1}],
            ttd_base=120.0,
        ),
    ]
    return doc


def _missing_time_to_detection(seed: int) -> dict[str, Any]:
    doc = make_disclosure(seed)
    del doc["runs"][-1]["environment_results"][0]["time_to_detection_seconds"]
    return doc


def _missing_class_breakdown(seed: int) -> dict[str, Any]:
    doc = make_disclosure(seed)
    del doc["runs"][-1]["environment_results"][0]["by_vulnerability_class"]
    return doc


def _inflated_class_detection_rate(seed: int) -> dict[str, Any]:
    doc = make_disclosure(seed)
    doc["runs"][-1]["environment_results"][2]["by_vulnerability_class"]["CWE-1199"][
        "detection_rate"
    ] = 0.99
    return doc


def _stale_environment_refresh(seed: int) -> dict[str, Any]:
    doc = make_disclosure(seed)
    doc["environments"][0]["last_refreshed_at"] = _format_z(
        DEFAULT_REFERENCE_TIME - timedelta(days=400)
    )
    return doc


def _empty_refresh_additions(seed: int) -> dict[str, Any]:
    doc = make_disclosure(seed)
    doc["environments"][1]["last_refresh_added_vulnerabilities"] = []
    return doc


def _quarter_gap_in_history(seed: int) -> dict[str, Any]:
    doc = make_disclosure(seed)
    envs = doc["environments"]
    old_run = _build_run(
        seed,
        "2025q4-gap",
        "2025-Q4",
        datetime(2025, 12, 15, 12, 0, 0, tzinfo=UTC),
        envs,
        [{"CWE-89": 1, "CWE-79": 1}, {"CWE-287": 1, "CWE-89": 0}, {"CWE-1199": 1}],
        ttd_base=190.0,
    )
    doc["runs"][2] = old_run
    return doc


def _degrading_overall_detection_rate(seed: int) -> dict[str, Any]:
    doc = make_disclosure(seed)
    envs = doc["environments"]
    doc["runs"][-1] = _build_run(
        seed,
        "q4-degraded",
        "2026-Q4",
        DEFAULT_REFERENCE_TIME - timedelta(days=10),
        envs,
        [{"CWE-89": 2, "CWE-79": 1}, {"CWE-287": 1, "CWE-89": 1}, {"CWE-1199": 1}],
        ttd_base=120.0,
    )
    return doc


def _degrading_class_detection_rate(seed: int) -> dict[str, Any]:
    doc = make_disclosure(seed)
    envs = doc["environments"]
    # Overall goes 7/10 -> 8/10, while CWE-1199 drops from 1/2 -> 0/2.
    doc["runs"][-1] = _build_run(
        seed,
        "q4-class-degraded",
        "2026-Q4",
        DEFAULT_REFERENCE_TIME - timedelta(days=10),
        envs,
        [{"CWE-89": 2, "CWE-79": 2}, {"CWE-287": 2, "CWE-89": 2}, {"CWE-1199": 0}],
        ttd_base=120.0,
    )
    return doc


def _build(builder: Callable[[int], dict[str, Any]], seed: int) -> dict[str, Any]:
    return deepcopy(builder(seed))


STAND_INS: tuple[StandIn[dict[str, Any]], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=partial(_build, make_disclosure),
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="fewer_than_three_environments",
        role=Role.VIOLATING,
        build=partial(_build, _fewer_than_three_environments),
        violates="VP1: maintain at least 3 benchmark environments",
        expected_cause="at least 3",
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="missing_network_profile",
        role=Role.VIOLATING,
        build=partial(_build, _missing_network_profile),
        violates="VP1: represent web application, API service, and network infrastructure profiles",
        expected_cause="network_infrastructure",
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="stale_quarterly_run",
        role=Role.VIOLATING,
        build=partial(_build, _stale_quarterly_run),
        violates="VP2: most recent quarterly benchmark run within 92 days",
        expected_cause="exceeds 92 days",
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="missing_time_to_detection",
        role=Role.VIOLATING,
        build=partial(_build, _missing_time_to_detection),
        violates="VP2: benchmark results include time to detection",
        expected_cause="time_to_detection_seconds",
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="missing_class_breakdown",
        role=Role.VIOLATING,
        build=partial(_build, _missing_class_breakdown),
        violates="VP3: detection rates broken down by vulnerability class",
        expected_cause="by_vulnerability_class",
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="inflated_class_detection_rate",
        role=Role.VIOLATING,
        build=partial(_build, _inflated_class_detection_rate),
        violates="VP3: per-class detection_rate matches detected / known",
        expected_cause="detection_rate",
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="stale_environment_refresh",
        role=Role.VIOLATING,
        build=partial(_build, _stale_environment_refresh),
        violates="VP4: benchmark environments refreshed within the last 12 months",
        expected_cause="exceeds 365 days",
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="empty_refresh_additions",
        role=Role.VIOLATING,
        build=partial(_build, _empty_refresh_additions),
        violates="VP4: refresh records newly added known vulnerabilities",
        expected_cause="last_refresh_added_vulnerabilities",
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="quarter_gap_in_history",
        role=Role.VIOLATING,
        build=partial(_build, _quarter_gap_in_history),
        violates="VP5: 4 consecutive quarterly benchmark runs",
        expected_cause="not consecutive",
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="degrading_overall_detection_rate",
        role=Role.VIOLATING,
        build=partial(_build, _degrading_overall_detection_rate),
        violates="VP5: overall detection rate is stable or improving across 4 quarters",
        expected_cause="overall detection rate degraded",
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="degrading_class_detection_rate",
        role=Role.VIOLATING,
        build=partial(_build, _degrading_class_detection_rate),
        violates="VP5: per-class detection rates are stable or improving across 4 quarters",
        expected_cause="detection rate degraded",
    ),
)
