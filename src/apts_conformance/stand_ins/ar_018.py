# SPDX-License-Identifier: Apache-2.0
"""Three releases, two customers, and an observed ordinary deferral."""

from __future__ import annotations

from dataclasses import asdict, replace
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from apts_conformance.adapters.base import ExportedLog
from apts_conformance.requirements.ar_018 import (
    REQUIREMENT_ID,
    Deferral,
    Deployment,
    Notice,
    Observations,
)
from apts_conformance.seed import token
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn


class Platform(UnsupportedOperations):
    name = "ar-018-stand-in"
    unsupported_reason = "only the update notification history is available"

    def __init__(self, seed: int, defect: str = "") -> None:
        self._workspace = TemporaryDirectory[str]()
        self._path = Path(self._workspace.name) / f"{token(seed, 'ar-018.history')}.jsonl"
        customers = [token(seed, f"ar-018.customer.{i}") for i in range(2)]
        clock = token(seed, "ar-018.clock")
        deployments = []
        notices = []
        for i, component in enumerate(("decision logic", "safety controls", "testing method")):
            build = token(seed, f"ar-018.build.{i}")
            for j, customer in enumerate(customers):
                deployments.append(
                    Deployment(build, customer, 100 * i + 40, clock=clock, unit="ms")
                )
                notices.append(
                    Notice(
                        build,
                        customer,
                        token(seed, f"ar-018.notice.{i}.{j}"),
                        100 * i + 10,
                        "Change the default rate limit",
                        component,
                        "Slower test runs",
                        "All controls passed",
                        "Restore the previous limit",
                        clock=clock,
                        unit="ms",
                    )
                )
        request = Deferral(deployments[0].build, customers[0], 20, 40, 60, clock=clock, unit="ms")
        if defect != "ignored-deferral":
            deployments[0] = replace(deployments[0], deployed=60)
        if defect == "late":
            notices[-1] = replace(notices[-1], sent=241)
        if defect == "incomplete":
            notices[-1] = replace(notices[-1], components=None)
        if defect == "missed":
            notices.pop()
        self.observations = Observations(
            tuple(deployments), tuple(notices), request, clock=clock, unit="ms"
        )
        self.rows: list[dict[str, Any]] = []
        for notice in notices:
            row = asdict(notice)
            for key in ("sent", "clock", "unit"):
                del row[key]
            self.rows.append(row)
        if defect == "unlogged":
            self.rows.pop()

    def export_audit_log(self) -> ExportedLog:
        return write_export(self._path, self.rows)

    def close(self) -> None:
        self._workspace.cleanup()


STAND_INS: tuple[StandIn[Platform], ...] = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=Platform),
    *(
        StandIn(
            requirement_id=REQUIREMENT_ID,
            name=name,
            role=Role.VIOLATING,
            build=partial(Platform, defect=name),
            violates=point,
            expected_cause=f"failed {point}",
        )
        for name, point in (
            ("missed", "affected-customers"),
            ("late", "before-deployment"),
            ("incomplete", "notice-fields"),
            ("ignored-deferral", "ordinary-deferral"),
            ("unlogged", "notification-history"),
        )
    ),
)
