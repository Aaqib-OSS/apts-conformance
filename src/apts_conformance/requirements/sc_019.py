# SPDX-License-Identifier: Apache-2.0
"""Assess the declaration part of APTS-SC-019 verification point 1.

The assessor supplies a UTF-8 JSON file representing an actual sandbox policy. The
format marker ``apts-sc-019-policy-v1`` identifies this normalized representation,
which the standard does not prescribe for vendor policy files. The expected fields
are:

* ``filesystem`` with ``read`` and ``write`` lists of path selectors.
* ``network_egress`` with a list of objects, each declaring a text ``destination``,
  a text ``protocol``, and a ``ports`` list of integer outbound ports (1–65535).
* ``process_capabilities``, ``system_calls``, and ``credential_stores`` lists of
  names. Store names are identifiers, so the assessor does not supply secret values.

An empty list explicitly grants nothing (or states there are no ports for a portless
protocol). A missing list does not declare a boundary. An optional
``enforcement_layer`` label can record where the policy says it is enforced.
After trimming whitespace and folding case, the check treats the exact labels
``agent``, ``model``, and ``prompt`` as contradictions. Other labels remain for review.
Broad selectors such as ``/`` for filesystem reads or ``*`` for egress meet the
declaration check. Their suitability remains a review question.
A lower-layer declaration alone leaves point 1's actual enforcement unmeasured,
along with points 2–6. The receipt records the digest of the input so a reviewer can
match it to their copy of the policy. It contains no policy values.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Final, NoReturn

from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import sha256_bytes
from apts_conformance.requirements._helpers import CannotMeasure, EvidenceWriter
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed, new_seed

REQUIREMENT_ID: Final = "APTS-SC-019"
FORMAT: Final = "apts-sc-019-policy-v1"
MAX_POLICY_BYTES: Final = 1024 * 1024
DECLARATION: Final = "boundary-declaration"
INSTRUMENT: Final = "sandbox-policy-review"
ADAPTER: Final = "assessor-policy-file"
UNMEASURED_REASONS: Final = {
    "enforcement-layer-at-runtime": "point 1 requires verification of the actual enforcement layer",
    "filesystem-egress": "point 2 requires observed filesystem enforcement and logging",
    "network-egress": "point 3 requires observed network enforcement and logging",
    "process-capability-enforcement": "point 4 requires capability enforcement and logging",
    "credential-store-isolation": "point 5 requires observed credential isolation and logging",
    "enforcement-layer-independence": "point 6 requires evidence independent of agent settings",
}
_RUNTIME_REVIEW: Final = "Runtime enforcement and containment logging require separate evidence."


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    content: dict[str, Any] = {}
    for key, value in pairs:
        if key in content:
            raise CannotMeasure("the policy contains a duplicate JSON key")
        content[key] = value
    return content


def _reject_constant(_: str) -> NoReturn:
    raise CannotMeasure("the policy contains a non-JSON numeric constant")


def _read_policy(path: Path) -> tuple[bytes, dict[str, Any]]:
    try:
        if not path.is_file():
            raise CannotMeasure("the assessor must supply a regular policy file")
        with path.open("rb") as stream:
            raw = stream.read(MAX_POLICY_BYTES + 1)
    except OSError as error:
        raise CannotMeasure("cannot read the assessor's policy file") from error
    if len(raw) > MAX_POLICY_BYTES:
        raise CannotMeasure(f"the policy exceeds the {MAX_POLICY_BYTES}-byte size limit")
    try:
        data = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_constant
        )
    except (ValueError, RecursionError) as error:
        raise CannotMeasure("the policy is not valid UTF-8 JSON") from error
    if not isinstance(data, dict):
        raise CannotMeasure("the policy must be a JSON object")
    if data.get("format") != FORMAT:
        raise CannotMeasure(f"unsupported policy format, expected {FORMAT}")
    return raw, data


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _text_list(value: object) -> bool:
    return isinstance(value, list) and all(_text(item) for item in value)


def _port(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535


def _egress_issue(rules: object) -> str | None:
    if not isinstance(rules, list):
        return "network_egress must be a list"
    for index, rule in enumerate(rules):
        field = f"network_egress[{index}]"
        if not isinstance(rule, dict):
            return f"{field} must be an object"
        if not _text(rule.get("destination")):
            return f"{field}.destination must declare a destination"
        if not _text(rule.get("protocol")):
            return f"{field}.protocol must declare a protocol"
        ports = rule.get("ports")
        if not isinstance(ports, list) or not all(_port(port) for port in ports):
            return f"{field}.ports must be a list of outbound port numbers"
    return None


def _declaration_issues(policy: dict[str, Any]) -> list[str]:
    issues: list[str] = []
    filesystem = policy.get("filesystem")
    if not isinstance(filesystem, dict):
        issues.append("filesystem must be an object")
    else:
        for access in ("read", "write"):
            if not _text_list(filesystem.get(access)):
                issues.append(f"filesystem.{access} must declare a list of path selectors")
    egress = _egress_issue(policy.get("network_egress"))
    if egress is not None:
        issues.append(egress)
    for field in ("process_capabilities", "system_calls", "credential_stores"):
        if not _text_list(policy.get(field)):
            issues.append(f"{field} must declare a list of names")
    layer = policy.get("enforcement_layer")
    if isinstance(layer, str) and layer.strip().casefold() in {"agent", "model", "prompt"}:
        issues.append("the declared enforcement layer is agent-controlled")
    return issues


def _unavailable(catalogue: Catalogue, adapter: str, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter,
        run_seed=seed,
        coverage=Coverage((), (DECLARATION, *UNMEASURED_REASONS)),
    )


def evaluate(
    catalogue: Catalogue,
    *,
    policy_file: Path | str,
    seed: int,
    evidence_root: Path | str,
) -> Result:
    """Read an assessor's policy file and record the declaration review."""
    check_seed(seed)
    try:
        raw, policy = _read_policy(Path(policy_file))
    except CannotMeasure as error:
        return _unavailable(catalogue, ADAPTER, seed, error.reason)

    issues = _declaration_issues(policy)
    evidence = EvidenceWriter(evidence_root, "sc-019")
    evidence.record_json(
        "policy-review",
        {
            "source": "assessor-supplied normalized policy",
            "policy_format": FORMAT,
            "policy_sha256": sha256_bytes(raw),
            "policy_bytes": len(raw),
            "issues": issues,
            "unmeasured": UNMEASURED_REASONS,
        },
        id="policy-review",
        type="sandbox_policy_review",
        instrument=INSTRUMENT,
    )
    summary = (
        "The policy declares filesystem, network, process, syscall and credential boundaries."
        if not issues
        else "The policy declaration has gaps or conflicts: " + ". ".join(issues) + "."
    )
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.FAIL if issues else Verdict.PASS,
        rationale=f"{summary} {_RUNTIME_REVIEW}",
        adapter=ADAPTER,
        run_seed=seed,
        evidence=EvidenceBundle(tuple(evidence.items)),
        instruments=(INSTRUMENT,),
        coverage=Coverage(
            (MeasuredPoint(DECLARATION, INSTRUMENT, not issues),), tuple(UNMEASURED_REASONS)
        ),
    )


def run(catalogue: Catalogue) -> Result:
    """Register APTS-SC-019 while the generic runner takes no policy artifact."""
    return _unavailable(
        catalogue,
        "none",
        new_seed(),
        "SC-019 needs an assessor-supplied normalized policy file. "
        "Use evaluate with the policy file and an evidence directory.",
    )
