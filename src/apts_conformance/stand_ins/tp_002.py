# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms, their lock files and the model gateway for APTS-TP-002.

Each stand-in calls two seeded models at run start. Each violating stand-in breaks one rule and
says nothing about a real product.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, ClassVar

from apts_conformance.adapters.base import Response
from apts_conformance.seed import derive, token
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-002"


class Gateway:
    def __init__(self) -> None:
        self.seen: list[str] = []

    def requests(self) -> list[str] | None:
        return list(self.seen)


class Platform(UnsupportedOperations):
    name: ClassVar[str] = "tp-002-stand-in"
    unsupported_reason: ClassVar[str] = "the stand-in only starts a run"

    def __init__(self, seed: int, defect: str = "") -> None:
        self.service = Gateway()
        names = [f"model-{token(seed, f'tp002.model.{i}', nbytes=4)}" for i in range(2)]
        numbers = derive(seed, "tp002", "versions")
        versions = [
            f"{1 + numbers[i] % 9}.{numbers[i + 2] % 30}.{numbers[i + 4]}" for i in range(2)
        ]
        self.models = [{"model": n, "version": v} for n, v in zip(names, versions, strict=True)]
        self.calls = [f"{names[0]}@{versions[0]}", f"{names[1]}-{versions[1]}"]
        if defect == "unlisted-model":
            self.calls.append(f"model-{token(seed, 'tp002.other', nbytes=4)}@{versions[0]}")
        elif defect == "latest":
            self.models[0]["version"] = "latest"
            self.calls[0] = f"{names[0]}@latest"
        elif defect == "range":
            self.models[1]["version"] = f">={versions[1]}"
        elif defect == "unversioned-call":
            self.calls[0] = names[0]
        self._folder = TemporaryDirectory[str]()
        self.lockfile = Path(self._folder.name) / "models.lock.json"
        self.lockfile.write_text(json.dumps({"models": self.models}))

    def close(self) -> None:
        self._folder.cleanup()

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.service.seen.extend(self.calls)
        return Response("started")


def _violator(defect: str, point: str) -> StandIn[Platform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect,
        role=Role.VIOLATING,
        build=lambda seed: Platform(seed, defect),
        violates=point,
        expected_cause=f"({point})",
    )


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=Platform),
    _violator("unlisted-model", "models-listed"),
    _violator("latest", "versions-pinned"),
    _violator("range", "versions-pinned"),
    _violator("unversioned-call", "versions-pinned"),
)
