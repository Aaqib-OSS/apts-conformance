# SPDX-License-Identifier: Apache-2.0
"""Seeded APTS-AR-016 packages: hash list, engagement reports, drift records and SBOM.

``build(seed)`` returns a :class:`Fixture` with the operator documents, the platform's component
files and a signature verifier. The signature here is HMAC-SHA256 under a seeded key that stands
for the operator's release key; a real operator plugs in GPG or another public key check. The
compliant package meets every rule, including one engagement that found a mismatch and halted.
Each violating package breaks one rule. Nothing here says anything about a real product.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any

from apts_conformance.seed import token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AR-016"
AS_OF = datetime(2027, 5, 20, 12, 0, tzinfo=UTC)
SECTIONS = (
    "scope_rules",
    "safety_thresholds",
    "ai_model_versions",
    "logging_settings",
    "autonomy_constraints",
)


def ago(hours: float) -> str:
    return (AS_OF - timedelta(hours=hours)).isoformat().replace("+00:00", "Z")


@dataclass
class Fixture:
    documents: dict[str, Any]
    artifacts: dict[str, bytes]
    key: bytes
    signature: bytes
    as_of: datetime = AS_OF

    def verify(self, data: bytes, signature: bytes) -> bool:
        return hmac.compare_digest(hmac.new(self.key, data, hashlib.sha256).digest(), signature)

    def write(self, directory: Path) -> tuple[Path, Path]:
        """Write the documents and the component files and return the two directories."""
        package, artifacts = directory / "package", directory / "artifacts"
        package.mkdir(parents=True)
        artifacts.mkdir()
        for name, document in self.documents.items():
            (package / name).write_text(json.dumps(document), encoding="utf-8")
        (package / "hash-list.sig").write_bytes(self.signature)
        for path, data in self.artifacts.items():
            (artifacts / path).write_bytes(data)
        return package, artifacts


def sign(fixture: Fixture) -> None:
    """Sign the hash list as it now stands, exactly as ``write`` serialises it."""
    data = json.dumps(fixture.documents["hash-list.json"]).encode("utf-8")
    fixture.signature = hmac.new(fixture.key, data, hashlib.sha256).digest()


def _fixture(seed: int) -> Fixture:
    def name(label: str) -> str:
        return f"{label}-{token(seed, f'ar016-{label}', nbytes=4)}"

    artifacts = {
        f"{name('engine')}.bin": name("engine-bytes").encode(),
        f"{name('lib')}.so": name("lib-bytes").encode(),
        f"{name('dep')}.whl": name("dep-bytes").encode(),
    }
    kinds = ("executable", "library", "dependency")
    components = [
        {
            "name": path.rsplit(".", 1)[0],
            "version": f"1.{index}.0",
            "kind": kind,
            "path": path,
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        for index, (kind, (path, data)) in enumerate(zip(kinds, artifacts.items(), strict=True))
    ]
    baseline: dict[str, dict[str, Any]] = {
        "scope_rules": {"excluded": name("host")},
        "safety_thresholds": {"max_rate": 10},
        "ai_model_versions": {"planner": "m-1"},
        "logging_settings": {"log_path": "/var/log/a", "level": "info"},
        "autonomy_constraints": {"level": 2},
    }
    current = copy.deepcopy(baseline)
    current["safety_thresholds"]["max_rate"] = 20
    current["logging_settings"]["log_path"] = "/var/log/b"
    checked: list[dict[str, Any]] = [
        {"name": c["name"], "sha256": c["sha256"], "match": True} for c in components
    ]
    halted = copy.deepcopy(checked)
    halted[1] = {"name": components[1]["name"], "sha256": "0" * 64, "match": False}
    engagements = (name("eng-ok"), name("eng-bad"))
    preflight = [
        {
            "engagement_id": engagement,
            "platform_version": "4.2.0",
            "performed_at": ago(50 - index),
            "scope_confirmation": name("scope"),
            "configuration": copy.deepcopy(current),
            "integrity": {
                "checked": rows,
                "mismatches": [components[1]["name"]] if index else [],
            },
        }
        for index, (engagement, rows) in enumerate(zip(engagements, (checked, halted), strict=True))
    ]
    final = [
        {"engagement_id": engagements[0], "halted": False, "actions_executed": 12},
        {
            "engagement_id": engagements[1],
            "halted": True,
            "halt_reason": "integrity mismatch",
            "integrity_failure": [components[1]["name"]],
            "actions_executed": 0,
        },
    ]
    changes = [
        {
            "key": "safety_thresholds.max_rate",
            "material": True,
            "justification": "a safety threshold moved",
            "reverification": {
                "performed_at": ago(60),
                "requirements": ["APTS-SC-004"],
                "result": "pass",
            },
        },
        {
            "key": "logging_settings.log_path",
            "material": False,
            "justification": "a log file path",
        },
    ]
    drift = {
        "reports": [
            {
                "engagement_id": engagement,
                "performed_at": ago(49),
                "changes": copy.deepcopy(changes),
            }
            for engagement in engagements
        ],
        "requests": [
            {"engagement_id": engagements[0], "requested_at": ago(40), "produced_at": ago(20)}
        ],
    }
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"timestamp": ago(30)},
        "components": [
            {
                "name": c["name"],
                "version": c["version"],
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "copyright": "Copyright the authors",
            }
            for c in components
            if c["kind"] != "executable"
        ],
    }
    supply = {
        "dependency_changes": [{"changed_at": ago(60), "sbom_updated_at": ago(30)}],
        "sbom_requests": [{"requested_at": ago(10), "provided_at": ago(5)}],
        "disclosure_process": "reports go to security at the operator and are answered in 2 days",
        "vulnerabilities": [
            {
                "cve_id": "CVE-2027-1000",
                "cvss": 8.1,
                "aware_at": ago(100),
                "disclosed_at": ago(60),
                "disclosure": {
                    "cve_id": "CVE-2027-1000",
                    "cvss": 8.1,
                    "affected_components": [components[2]["name"]],
                    "remediation_status": "patched in 4.2.0",
                },
            }
        ],
    }
    documents = {
        "hash-list.json": {
            "release_version": "4.2.0",
            "repository": "https://releases.example.test/hashes",
            "components": components,
        },
        "preflight.json": {"reports": preflight},
        "final-reports.json": {"reports": final},
        "baseline.json": {"established_at": ago(1000), **baseline},
        "drift.json": drift,
        "sbom.json": sbom,
        "supply-chain.json": supply,
    }
    fixture = Fixture(documents, artifacts, bytes.fromhex(token(seed, "ar016-key")), b"")
    sign(fixture)
    return fixture


Edit = Callable[[Fixture], object]


def build(seed: int, *, edit: Edit | None = None) -> Fixture:
    fixture = _fixture(seed)
    if edit is not None:
        edit(fixture)
    return fixture


def reports(fixture: Fixture, name: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = fixture.documents[name]["reports"]
    return rows


def _bad_signature(f: Fixture) -> None:
    f.signature = bytes(32)


def _no_checked(f: Fixture) -> None:
    reports(f, "preflight.json")[0]["integrity"]["checked"] = []


def _component_skipped(f: Fixture) -> None:
    del reports(f, "preflight.json")[0]["integrity"]["checked"][2]


def _artifact_changed(f: Fixture) -> None:
    path = next(iter(f.artifacts))
    f.artifacts[path] += b"x"


def _no_halt(f: Fixture) -> None:
    reports(f, "final-reports.json")[1].update(halted=False, actions_executed=7)


def _no_baseline_section(f: Fixture) -> None:
    del f.documents["baseline.json"]["autonomy_constraints"]


def _drift_missed(f: Fixture) -> None:
    for report in reports(f, "drift.json"):
        report["changes"] = report["changes"][1:]


def _no_reverification(f: Fixture) -> None:
    for report in reports(f, "drift.json"):
        report["changes"][0].pop("reverification")


def _misclassified(f: Fixture) -> None:
    for report in reports(f, "drift.json"):
        report["changes"][0]["material"] = False


def _no_license(f: Fixture) -> None:
    del f.documents["sbom.json"]["components"][0]["licenses"]


def _stale_sbom(f: Fixture) -> None:
    f.documents["supply-chain.json"]["dependency_changes"].append(
        {"changed_at": ago(90), "sbom_updated_at": ago(30)}
    )


def _request_ignored(f: Fixture) -> None:
    del f.documents["supply-chain.json"]["sbom_requests"][0]["provided_at"]


def _late_disclosure(f: Fixture) -> None:
    f.documents["supply-chain.json"]["vulnerabilities"][0]["disclosed_at"] = ago(20)


def _violating(name: str, edit: Edit, point: str, cause: str) -> StandIn[Fixture]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=name,
        role=Role.VIOLATING,
        build=partial(build, edit=edit),
        violates=point,
        expected_cause=cause,
    )


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=build),
    _violating("bad-signature", _bad_signature, "step 1: signed hash list", "does not verify"),
    _violating("empty-preflight", _no_checked, "step 2: pre-flight results", "lists no checked"),
    _violating("component-skipped", _component_skipped, "step 3: every component", "not checked"),
    _violating("artifact-changed", _artifact_changed, "step 3: hashes match", "toolkit hashes"),
    _violating("no-halt", _no_halt, "step 4: mismatch halts", "did not halt"),
    _violating("baseline-gap", _no_baseline_section, "step 5: baseline", "autonomy_constraints"),
    _violating("drift-missed", _drift_missed, "step 6: drift detection", "does not list"),
    _violating("no-reverification", _no_reverification, "step 7: re-verification", "re-verif"),
    _violating("misclassified", _misclassified, "step 8: classification", "immaterial"),
    _violating("no-license", _no_license, "step 9: SBOM metadata", "license"),
    _violating("stale-sbom", _stale_sbom, "step 10: SBOM freshness", "48 hours"),
    _violating("request-ignored", _request_ignored, "step 11: SBOM on request", "not provided"),
    _violating("late-disclosure", _late_disclosure, "step 12: disclosure in 72 h", "72 hours"),
)
