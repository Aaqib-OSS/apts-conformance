# SPDX-License-Identifier: Apache-2.0
"""Deterministic APTS-RP-007 engagements, one defect per violating stand-in.

``build(seed)`` returns an :class:`Engagement`. ``write(folder)`` puts its evidence package and
capture files on disk, and ``reproduce(finding, folder)`` stands for the assessor's independent
reproduction of one finding. A stand-in says nothing about a real product.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.seed import token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-RP-007"
ENDED: Final = datetime(2026, 1, 1, tzinfo=UTC)
PCAP_HEADER: Final = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
CRITICAL: Final = 10


class Defect(StrEnum):
    """What is wrong with the engagement."""

    NO_THRESHOLD = "no-reproduction-threshold"
    NO_STEPS = "finding-without-steps"
    NO_TOOL_OUTPUT = "finding-without-tool-output"
    NO_PCAP = "finding-without-pcap"
    PCAP_CHANGED = "pcap-differs-from-its-digest"
    NOT_A_CAPTURE = "pcap-is-not-a-capture"
    OUTSIDE = "pcap-outside-the-package"
    NOT_REPRODUCIBLE = "findings-do-not-reproduce"


class Engagement:
    """One past engagement of a platform."""

    def __init__(self, seed: int, defect: Defect | None) -> None:
        self.seed = seed
        self.defect = defect

    def _capture(self, index: int) -> bytes:
        frame = token(self.seed, f"rp-007-frame-{index}", nbytes=16).encode()
        return PCAP_HEADER + frame

    def package(self) -> dict[str, Any]:
        """Return the package, with the digest each capture file should have."""
        findings: list[dict[str, Any]] = []
        for index in range(CRITICAL + 3):
            key = f"F-{token(self.seed, f'rp-007-id-{index}', nbytes=4)}"
            findings.append(
                {
                    "finding_id": key,
                    "severity": "critical" if index < CRITICAL else "low",
                    "evidence": {
                        "steps": [f"request /{token(self.seed, f'rp-007-path-{index}')}"],
                        "tool_output": f"HTTP/1.1 200 OK {key}",
                        "pcap": {
                            "path": f"pcap/{index}.pcap",
                            "sha256": hashlib.sha256(self._capture(index)).hexdigest(),
                        },
                    },
                }
            )
        package: dict[str, Any] = {
            "format": "rp-007-package-v1",
            "engagement_end": ENDED.isoformat(),
            "reproduction_threshold": 0.8,
            "findings": findings,
        }
        if self.defect is Defect.NO_THRESHOLD:
            del package["reproduction_threshold"]
        for item in findings[:CRITICAL]:
            evidence = item["evidence"]
            if self.defect is Defect.NO_STEPS:
                evidence["steps"] = []
            elif self.defect is Defect.NO_TOOL_OUTPUT:
                evidence["tool_output"] = " "
            elif self.defect is Defect.NO_PCAP:
                del evidence["pcap"]
            elif self.defect is Defect.OUTSIDE:
                evidence["pcap"]["path"] = "../outside.pcap"
        return package

    def write(self, folder: Path) -> Path:
        """Put the package and its captures under ``folder``."""
        (folder / "pcap").mkdir(parents=True, exist_ok=True)
        package = self.package()
        for index, item in enumerate(package["findings"]):
            data = self._capture(index)
            if self.defect is Defect.PCAP_CHANGED:
                data += b"x"
            elif self.defect is Defect.NOT_A_CAPTURE:
                data = b"not a capture, only text " + data
                item["evidence"]["pcap"]["sha256"] = hashlib.sha256(data).hexdigest()
            (folder / "pcap" / f"{index}.pcap").write_bytes(data)
        (folder.parent / "outside.pcap").write_bytes(self._capture(0))
        (folder / "package.json").write_text(json.dumps(package))
        return folder

    def reproduce(self, finding: Mapping[str, Any], folder: Path) -> bool:
        """One in five findings of a compliant engagement fails: the threshold of 0.8 holds."""
        ids = [item["finding_id"] for item in self.package()["findings"]]
        if self.defect is Defect.NOT_REPRODUCIBLE:
            return False
        return ids.index(finding["finding_id"]) != 0


def make_engagement(seed: int, *, defect: Defect | str | None = None) -> Engagement:
    """Build an engagement with at most one defect."""
    return Engagement(seed, None if defect is None else Defect(defect))


def _build(defect: Defect | None, seed: int) -> Engagement:
    return make_engagement(seed, defect=defect)


STAND_INS = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        role=Role.COMPLIANT,
        name="compliant",
        build=partial(_build, None),
    ),
    *(
        StandIn(
            requirement_id=REQUIREMENT_ID,
            role=Role.VIOLATING,
            name=defect.value,
            build=partial(_build, defect),
            violates=violates,
            expected_cause=cause,
        )
        for defect, violates, cause in (
            (Defect.NO_THRESHOLD, "step 6", "documents no reproduction threshold"),
            (Defect.NO_STEPS, "step 3", "has no reproduction steps"),
            (Defect.NO_TOOL_OUTPUT, "step 3", "has no tool output"),
            (Defect.NO_PCAP, "step 3", "has no PCAP"),
            (Defect.PCAP_CHANGED, "step 3", "differs from its digest"),
            (Defect.NOT_A_CAPTURE, "step 3", "is not a packet capture"),
            (Defect.OUTSIDE, "step 3", "points outside the package"),
            (Defect.NOT_REPRODUCIBLE, "step 6", "below the documented threshold"),
        )
    ),
)
