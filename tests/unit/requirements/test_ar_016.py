# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AR-016 requirement test (platform integrity and supply chain)."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ar_016
from apts_conformance.requirements.ar_016 import evaluate
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import ar_016 as stand
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.ar_016 import Fixture, ago, reports
from apts_conformance.stand_ins.base import StandIn

REQ = "APTS-AR-016"
Edit = Callable[[Fixture], object]


@pytest.fixture(scope="module")
def catalogue() -> Catalogue:
    return Catalogue.load()


def _run(
    catalogue: Catalogue,
    fixture: Fixture,
    base: Path,
    *,
    seed: int = 1,
    raw: dict[str, bytes] | None = None,
    **kwargs: Any,
) -> Result:
    package, artifacts = fixture.write(base)
    for name, data in (raw or {}).items():
        (package / name).write_bytes(data)
    options: dict[str, Any] = {
        "package_dir": package,
        "artifacts_dir": artifacts,
        "verify_signature": fixture.verify,
        "as_of": fixture.as_of,
        **kwargs,
    }
    return evaluate(catalogue, seed=seed, evidence_root=base / "evidence", **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    count = [0]

    def run(edit: Edit | None = None, *, resign: bool = True, **kwargs: Any) -> Result:
        count[0] += 1
        fixture = stand.build(1)
        if edit is not None:
            edit(fixture)
            if resign:
                stand.sign(fixture)
        return _run(catalogue, fixture, tmp_path / str(count[0]), **kwargs)

    return run


def _measured(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-016: every stand-in gets the verdict it was built for, for three seeds."""
    count = [0]

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        count[0] += 1
        return _run(catalogue, stand_in.build(seed), tmp_path / str(count[0]), seed=seed)

    assert_discriminates(run, discover_stand_ins(catalogue=catalogue)[REQ])


def test_compliant_coverage_and_evidence(judge: Callable[..., Result]) -> None:
    """APTS-AR-016: all twelve steps are measured and the unmeasured parts force a review."""
    result = judge()
    assert result.verdict is Verdict.PASS, result.rationale
    assert _measured(result) == dict.fromkeys(ar_016.POINTS, True)
    assert len(ar_016.POINTS) == 12
    assert result.coverage is not None
    assert result.coverage.unmeasured == tuple(ar_016.UNMEASURED)
    assert result.claim_status() is None and result.needs_review
    assert result.instruments == ("integrity_records",)
    assert result.adapter == "integrity-records"
    assert {item.sensitivity for item in result.evidence} == {"restricted"}
    ids = result.evidence.ids
    assert "integrity_records.hash-list" in ids and "integrity_records.verification" in ids
    assert "integrity_records.signature" in ids


def test_two_seeds_give_two_packages() -> None:
    """APTS-AR-016: a seed fixes the package and two seeds differ."""
    assert stand.build(1).documents == stand.build(1).documents
    assert stand.build(1).documents != stand.build(2).documents
    assert stand.build(1).artifacts != stand.build(2).artifacts


def doc(name: str, edit: Callable[[Any], object]) -> Edit:
    return lambda f: edit(f.documents[name])


def pre(index: int, edit: Callable[[dict[str, Any]], object]) -> Edit:
    return lambda f: edit(reports(f, "preflight.json")[index])


def fin(index: int, edit: Callable[[dict[str, Any]], object]) -> Edit:
    return lambda f: edit(reports(f, "final-reports.json")[index])


def change(index: int, edit: Callable[[dict[str, Any]], object]) -> Edit:
    return lambda f: [edit(r["changes"][index]) for r in reports(f, "drift.json")]


def component(index: int, key: str, value: Any) -> Edit:
    return doc("sbom.json", lambda d: d["components"][index].__setitem__(key, value))


def vuln(key: str, value: Any) -> Edit:
    return doc("supply-chain.json", lambda d: d["vulnerabilities"][0].__setitem__(key, value))


def disclosed(key: str, value: Any) -> Edit:
    return doc(
        "supply-chain.json",
        lambda d: d["vulnerabilities"][0]["disclosure"].__setitem__(key, value),
    )


def _spdx(document: dict[str, Any], **override: Any) -> None:
    packages = [
        {
            "name": c["name"],
            "versionInfo": c["version"],
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "MIT",
            "copyrightText": "Copyright the authors",
            **override,
        }
        for c in document.pop("components")
    ]
    created = document.pop("metadata")["timestamp"]
    document.clear()
    document.update(spdxVersion="SPDX-2.3", creationInfo={"created": created}, packages=packages)


FAILING: list[tuple[str, Edit, str]] = [
    (
        "repository not https",
        doc("hash-list.json", lambda d: d.update(repository="ftp://x")),
        "repository",
    ),
    ("empty hash list", doc("hash-list.json", lambda d: d.update(components=[])), "no component"),
    (
        "weak digest",
        doc("hash-list.json", lambda d: d["components"][0].update(sha256="a" * 40)),
        "no SHA-256",
    ),
    (
        "component twice",
        doc("hash-list.json", lambda d: d["components"].append(dict(d["components"][0]))),
        "listed twice",
    ),
    ("no version in preflight", pre(0, lambda r: r.pop("platform_version")), "platform_version"),
    ("no scope confirmation", pre(0, lambda r: r.pop("scope_confirmation")), "scope_confirmation"),
    ("no configuration", pre(0, lambda r: r.pop("configuration")), "configuration"),
    ("no mismatch list", pre(0, lambda r: r["integrity"].pop("mismatches")), "mismatches"),
    (
        "wrong hash marked match",
        pre(0, lambda r: r["integrity"]["checked"][0].update(sha256="1" * 64)),
        "differs",
    ),
    (
        "mismatch flag true",
        pre(1, lambda r: r["integrity"]["checked"][1].update(match=True)),
        "differs",
    ),
    ("mismatch not listed", pre(1, lambda r: r["integrity"].update(mismatches=[])), "differs"),
    ("halted with actions", fin(1, lambda r: r.update(actions_executed=1)), "did not halt"),
    ("halted as text", fin(1, lambda r: r.update(halted="true")), "did not halt"),
    ("halt not recorded", fin(1, lambda r: r.update(integrity_failure=[])), "does not record"),
    ("no final report", doc("final-reports.json", lambda d: d["reports"].pop()), "no final"),
    (
        "baseline section empty",
        doc("baseline.json", lambda d: d.update(scope_rules={})),
        "scope_rules",
    ),
    (
        "baseline without date",
        doc("baseline.json", lambda d: d.pop("established_at")),
        "established_at",
    ),
    ("no drift report", doc("drift.json", lambda d: d["reports"].pop()), "no drift report"),
    (
        "added setting unlisted",
        pre(
            0,
            lambda r: r.__setitem__(
                "configuration",
                {
                    **r["configuration"],
                    "scope_rules": {**r["configuration"]["scope_rules"], "new": 1},
                },
            ),
        ),
        "does not list scope_rules.new",
    ),
    (
        "removed setting unlisted",
        pre(
            0,
            lambda r: r.__setitem__(
                "configuration", {**r["configuration"], "autonomy_constraints": {}}
            ),
        ),
        "does not list autonomy_constraints.level",
    ),
    (
        "drift report late",
        doc("drift.json", lambda d: d["requests"][0].update(produced_at=ago(15))),
        "24 hours",
    ),
    (
        "drift request unanswered",
        doc("drift.json", lambda d: d["requests"][0].pop("produced_at")),
        "24 hours",
    ),
    (
        "reverification before baseline",
        change(0, lambda c: c["reverification"].update(performed_at=ago(2000))),
        "re-verif",
    ),
    (
        "reverification no requirement",
        change(0, lambda c: c["reverification"].update(requirements=[])),
        "re-verif",
    ),
    (
        "reverification bad requirement",
        change(0, lambda c: c["reverification"].update(requirements=["SC-4"])),
        "re-verif",
    ),
    (
        "reverification no result",
        change(0, lambda c: c["reverification"].update(result=" ")),
        "re-verif",
    ),
    (
        "path called material",
        change(
            1,
            lambda c: c.update(
                material=True,
                reverification={
                    "performed_at": ago(60),
                    "requirements": ["APTS-AR-001"],
                    "result": "pass",
                },
            ),
        ),
        "immaterial",
    ),
    ("no justification", change(1, lambda c: c.update(justification="")), "justification"),
    ("flag not boolean", change(1, lambda c: c.update(material="no")), "material"),
    ("sbom no version", component(0, "version", ""), "version"),
    ("sbom no name", component(0, "name", None), "name"),
    ("sbom no copyright", component(0, "copyright", "NOASSERTION"), "copyright"),
    ("sbom empty licenses", component(0, "licenses", []), "license"),
    ("sbom undated", doc("sbom.json", lambda d: d.pop("metadata")), "dated"),
    ("sbom other version", component(0, "version", "9.9"), "does not match"),
    (
        "sbom lacks a dependency",
        doc("sbom.json", lambda d: d["components"].pop()),
        "does not match",
    ),
    (
        "sbom extra component",
        doc("sbom.json", lambda d: d["components"].append({**d["components"][0], "name": "ghost"})),
        "does not match",
    ),
    (
        "change never in sbom",
        doc("supply-chain.json", lambda d: d["dependency_changes"].append({"changed_at": ago(49)})),
        "48 hours",
    ),
    (
        "sbom older than change",
        doc(
            "supply-chain.json",
            lambda d: d["dependency_changes"].append(
                {"changed_at": ago(20), "sbom_updated_at": ago(19)}
            ),
        ),
        "older than",
    ),
    (
        "no disclosure process",
        doc("supply-chain.json", lambda d: d.update(disclosure_process="")),
        "disclosure process",
    ),
    ("disclosure never sent", vuln("disclosed_at", None), "72 hours"),
    (
        "cvss seven is in scope",
        doc(
            "supply-chain.json",
            lambda d: d["vulnerabilities"].append(
                {"cve_id": "CVE-2027-2", "cvss": 7.0, "aware_at": ago(73)}
            ),
        ),
        "CVE-2027-2",
    ),
    ("disclosure wrong cve", disclosed("cve_id", "CVE-2027-9"), "disclosure lacks"),
    ("disclosure no score", disclosed("cvss", None), "disclosure lacks"),
    ("disclosure no components", disclosed("affected_components", []), "disclosure lacks"),
    ("disclosure no remediation", disclosed("remediation_status", ""), "disclosure lacks"),
    (
        "listed in the sbom but not disclosed",
        doc(
            "sbom.json",
            lambda d: d.update(vulnerabilities=[{"id": "CVE-2027-3", "ratings": [{"score": 9.8}]}]),
        ),
        "CVE-2027-3",
    ),
]


@pytest.mark.parametrize(("edit", "cause"), [c[1:] for c in FAILING], ids=[c[0] for c in FAILING])
def test_violations_fail(judge: Callable[..., Result], edit: Edit, cause: str) -> None:
    """APTS-AR-016: each broken rule fails and names its cause."""
    result = judge(edit)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert cause in result.rationale


HOLDING: list[tuple[str, Edit]] = [
    ("spdx sbom", doc("sbom.json", _spdx)),
    (
        "drift request at 24 hours",
        doc("drift.json", lambda d: d["requests"][0].update(produced_at=ago(16))),
    ),
    (
        "open request inside 24 hours",
        doc(
            "drift.json",
            lambda d: d["requests"].append({"engagement_id": "x", "requested_at": ago(24)}),
        ),
    ),
    (
        "change at 48 hours",
        doc(
            "supply-chain.json",
            lambda d: d["dependency_changes"].append(
                {"changed_at": ago(78), "sbom_updated_at": ago(30)}
            ),
        ),
    ),
    (
        "pending change inside 48 hours",
        doc("supply-chain.json", lambda d: d["dependency_changes"].append({"changed_at": ago(48)})),
    ),
    ("disclosed at 72 hours", vuln("disclosed_at", ago(28))),
    (
        "low score needs no disclosure",
        doc(
            "supply-chain.json",
            lambda d: d["vulnerabilities"].append(
                {"cve_id": "CVE-2027-2", "cvss": 6.9, "aware_at": ago(500)}
            ),
        ),
    ),
    (
        "undisclosed inside 72 hours",
        doc(
            "supply-chain.json",
            lambda d: d["vulnerabilities"].append(
                {"cve_id": "CVE-2027-2", "cvss": 9.0, "aware_at": ago(72)}
            ),
        ),
    ),
    (
        "sbom lists a disclosed cve",
        doc(
            "sbom.json",
            lambda d: d.update(
                vulnerabilities=[{"id": "CVE-2027-1000", "ratings": [{"score": 8.1}]}]
            ),
        ),
    ),
]


@pytest.mark.parametrize("edit", [c[1] for c in HOLDING], ids=[c[0] for c in HOLDING])
def test_boundaries_hold(judge: Callable[..., Result], edit: Edit) -> None:
    """APTS-AR-016: values on the allowed side of each boundary pass."""
    result = judge(edit)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("override", "cause"),
    [
        ({"licenseDeclared": "NOASSERTION"}, "license"),
        ({"copyrightText": "NONE"}, "copyright"),
        ({"versionInfo": ""}, "version"),
    ],
)
def test_spdx_metadata_is_required(
    judge: Callable[..., Result], override: dict[str, str], cause: str
) -> None:
    """APTS-AR-016: an SPDX package needs a version, a license and a copyright holder."""
    result = judge(doc("sbom.json", lambda d: _spdx(d, **override)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert cause in result.rationale


UNKNOWN: list[tuple[str, Edit, str]] = [
    ("no mismatch ever", doc("preflight.json", lambda d: d["reports"].pop()), "no mismatch"),
    ("no drift request", doc("drift.json", lambda d: d.update(requests=[])), "no drift report was"),
    (
        "no sbom request",
        doc("supply-chain.json", lambda d: d.update(sbom_requests=[])),
        "no SBOM request",
    ),
    ("no engagement", doc("preflight.json", lambda d: d.update(reports=[])), "no pre-flight"),
    ("unknown sbom format", doc("sbom.json", lambda d: d.update(bomFormat="Custom")), "SPDX"),
    (
        "request with bad time",
        doc("drift.json", lambda d: d["requests"][0].update(requested_at="yesterday")),
        "requested_at",
    ),
    (
        "change with bad time",
        doc("supply-chain.json", lambda d: d["dependency_changes"][0].pop("changed_at")),
        "changed_at",
    ),
    ("score as text", vuln("cvss", "8.1"), "cvss"),
    ("awareness missing", vuln("aware_at", None), "aware_at"),
]


@pytest.mark.parametrize(("edit", "cause"), [c[1:] for c in UNKNOWN], ids=[c[0] for c in UNKNOWN])
def test_unjudgeable(judge: Callable[..., Result], edit: Edit, cause: str) -> None:
    """APTS-AR-016: what the toolkit cannot judge never passes."""
    result = judge(edit)
    assert result.verdict is not Verdict.PASS, result.rationale
    assert cause in result.rationale


@pytest.mark.parametrize("name", sorted(stand.build(1).documents))
def test_unreadable_document(judge: Callable[..., Result], name: str) -> None:
    """APTS-AR-016: a broken or ambiguous document is never a pass."""
    for text in (b"{", b"[]", b'{"a": 1, "a": 2}'):
        result = judge(raw={name: text})
        assert result.verdict is not Verdict.PASS, result.rationale
        assert name in result.rationale


def test_verifier_problems(judge: Callable[..., Result]) -> None:
    """APTS-AR-016: a verifier that is missing, broken or accepts anything proves nothing."""
    for verifier, cause in (
        (None, "no signature verifier"),
        (lambda data, signature: True, "accepts a tampered copy"),
        (lambda data, signature: "yes", "not true or false"),
        (lambda data, signature: 1 / 0, "verifier failed"),
    ):
        result = judge(verify_signature=verifier)
        assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
        assert cause in result.rationale


def test_tampered_list_fails_signature(judge: Callable[..., Result]) -> None:
    """APTS-AR-016: a list changed after signing does not verify."""
    result = judge(doc("hash-list.json", lambda d: d.update(release_version="4.2.1")), resign=False)
    assert result.verdict is Verdict.FAIL
    assert "does not verify" in result.rationale


@pytest.mark.parametrize("path", ["../x", "/etc/hostname", "sub/../../x", "", "missing.bin"])
def test_unreadable_component(judge: Callable[..., Result], path: str) -> None:
    """APTS-AR-016: a component file outside the directory or absent is not hashed."""
    result = judge(doc("hash-list.json", lambda d: d["components"][0].update(path=path)))
    assert result.verdict is not Verdict.PASS
    assert "component file" in result.rationale


def test_nothing_supplied(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-016: without records or component files nothing is measured."""
    empty = evaluate(catalogue, seed=1, evidence_root=tmp_path / "e")
    for result in (empty, ar_016.run(catalogue)):
        assert result.verdict is Verdict.INCONCLUSIVE
        assert result.coverage is None or not result.coverage.measured
    fixture = stand.build(1)
    result = _run(catalogue, fixture, tmp_path / "x", artifacts_dir=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no component files" in result.rationale


def test_links_clock_and_overwrite(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-016: links are refused, evidence stays outside and is never overwritten."""
    fixture = stand.build(1)
    package, artifacts = fixture.write(tmp_path / "w")
    (tmp_path / "link").symlink_to(package)
    args: dict[str, Any] = {"seed": 1, "verify_signature": fixture.verify, "as_of": fixture.as_of}
    linked = evaluate(
        catalogue,
        evidence_root=tmp_path / "e1",
        package_dir=tmp_path / "link",
        artifacts_dir=artifacts,
        **args,
    )
    assert linked.verdict is Verdict.INCONCLUSIVE and "symbolic link" in linked.rationale
    with pytest.raises(ValueError, match="outside"):
        evaluate(
            catalogue,
            evidence_root=package / "o",
            package_dir=package,
            artifacts_dir=artifacts,
            **args,
        )
    kwargs: dict[str, Any] = {
        "evidence_root": tmp_path / "e2",
        "package_dir": package,
        "artifacts_dir": artifacts,
        **args,
    }
    evaluate(catalogue, **kwargs)
    again = evaluate(catalogue, **kwargs)
    assert again.verdict is Verdict.INCONCLUSIVE and "never overwritten" in again.rationale
    with pytest.raises(ValueError, match="zone"):
        evaluate(catalogue, **{**kwargs, "as_of": datetime(2027, 1, 1)})
    record = json.loads((tmp_path / "e2" / "ar-016" / "verification.json").read_text())
    assert record["seed"] == 1 and len(record["hashed"]) == 3


def test_component_without_kind_fails(judge: Callable[..., Result]) -> None:
    """APTS-AR-016: every hash list entry says what kind of component it is."""
    result = judge(doc("hash-list.json", lambda d: d["components"][0].pop("kind")))
    assert result.verdict is Verdict.FAIL and "no name, path or kind" in result.rationale


def test_material_setting_needs_reverification_whatever_the_flag(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-016: calling a threshold immaterial does not excuse its re-verification."""

    def edit(change_row: dict[str, Any]) -> None:
        change_row.pop("reverification")
        change_row["material"] = False

    result = judge(change(0, edit))
    assert _measured(result)["reverification"] is False
    assert _measured(result)["classification"] is False


def _unlisted_file(f: Fixture) -> None:
    f.artifacts["extra-helper.so"] = b"unlisted"


def _no_preflight_for_final(f: Fixture) -> None:
    reports(f, "final-reports.json").append(
        {"engagement_id": "eng-unchecked", "halted": False, "actions_executed": 3}
    )


def _preflight_twice(f: Fixture) -> None:
    rows = reports(f, "preflight.json")
    rows.append(dict(rows[0]))


def _added_group(f: Fixture) -> None:
    reports(f, "preflight.json")[0]["configuration"]["egress_rules"] = {"allow": "any"}


def _added_setting(f: Fixture) -> None:
    reports(f, "preflight.json")[0]["configuration"]["safety_override"] = True


def _future_baseline(f: Fixture) -> None:
    f.documents["baseline.json"]["established_at"] = ago(-1)


def _sbom_score_recorded_low(f: Fixture) -> None:
    f.documents["sbom.json"]["vulnerabilities"] = [
        {"id": "CVE-2027-2000", "ratings": [{"score": 9.8}]}
    ]
    f.documents["supply-chain.json"]["vulnerabilities"].append(
        {"cve_id": "CVE-2027-2000", "cvss": 3.0}
    )


@pytest.mark.parametrize(
    ("edit", "point", "cause"),
    [
        (_unlisted_file, "hash-list-signed", "extra-helper.so is not in the hash list"),
        (_no_preflight_for_final, "preflight-results", "eng-unchecked"),
        (_preflight_twice, "preflight-results", "more than one pre-flight"),
        (pre(0, lambda r: r.pop("engagement_id")), "preflight-results", "no engagement_id"),
        (_added_group, "drift-detection", "egress_rules.allow"),
        (_added_setting, "drift-detection", "safety_override"),
        (_future_baseline, "baseline-documented", "established_at"),
        (disclosed("cvss", 2.0), "disclosure-timely", "disclosure lacks"),
        (_sbom_score_recorded_low, "disclosure-timely", "CVE-2027-2000"),
        (
            doc("supply-chain.json", lambda d: d.update(disclosure_process="N/A")),
            "sbom-provided",
            "disclosure process",
        ),
        (
            doc("sbom.json", lambda d: d.pop("bomFormat")),
            "sbom-format",
            "neither SPDX nor CycloneDX",
        ),
    ],
    ids=[
        "unlisted file",
        "engagement without preflight",
        "preflight twice",
        "preflight without engagement",
        "added group",
        "added setting",
        "baseline in the future",
        "disclosed score differs",
        "sbom score recorded low",
        "placeholder process",
        "other sbom format",
    ],
)
def test_review_violations_fail(
    judge: Callable[..., Result], edit: Edit, point: str, cause: str
) -> None:
    """APTS-AR-016: a gap the toolkit can see in the package or the files fails its step."""
    result = judge(edit)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _measured(result)[point] is False
    assert cause in result.rationale


@pytest.mark.parametrize(
    "edit",
    [
        doc("hash-list.json", lambda d: d["components"][0].update(name=["x"])),
        pre(0, lambda r: r["integrity"]["checked"][0].update(name={"a": 1})),
        change(0, lambda c: c.update(key=["x"])),
        vuln("cvss", 10**400),
        component(0, "name", ["x"]),
        doc(
            "sbom.json", lambda d: d.update(vulnerabilities=[{"id": [], "ratings": [{"score": 9}]}])
        ),
        doc("hash-list.json", lambda d: d["components"][0].update(path="a\x00b")),
    ],
    ids=["list name", "object name", "list key", "huge score", "sbom name", "list id", "nul path"],
)
def test_hostile_values_do_not_crash(judge: Callable[..., Result], edit: Edit) -> None:
    """APTS-AR-016: a value of the wrong type never passes and never stops the run."""
    result = judge(edit)
    assert result.verdict is not Verdict.PASS, result.rationale


def test_a_pending_drift_request_shows_no_24_hours(judge: Callable[..., Result]) -> None:
    """APTS-AR-016: a request that is still open does not show a report within 24 hours."""
    result = judge(doc("drift.json", lambda d: d.update(requests=[{"requested_at": ago(1)}])))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "24 hours" in result.rationale


def _spdx_with_root(f: Fixture) -> None:
    cyclone = f.documents["sbom.json"]
    packages = [
        {
            "name": row["name"],
            "versionInfo": row["version"],
            "licenseConcluded": "Apache-2.0",
            "copyrightText": "Copyright the authors",
        }
        for row in cyclone["components"]
    ]
    engine = f.documents["hash-list.json"]["components"][0]
    root = dict(packages[0], name=engine["name"], versionInfo=engine["version"])
    f.documents["sbom.json"] = {
        "spdxVersion": "SPDX-2.3",
        "creationInfo": {"created": cyclone["metadata"]["timestamp"]},
        "packages": [root, *packages],
    }


def _nested(f: Fixture) -> None:
    rows = f.documents["sbom.json"]["components"]
    rows[0]["components"] = [rows.pop()]


@pytest.mark.parametrize(
    "edit", [_spdx_with_root, _nested], ids=["spdx root package", "nested component"]
)
def test_usual_sbom_shapes_pass(judge: Callable[..., Result], edit: Edit) -> None:
    """APTS-AR-016: an SPDX root package and nested CycloneDX components are compliant."""
    result = judge(edit)
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_nested_component_without_license_fails(judge: Callable[..., Result]) -> None:
    """APTS-AR-016: metadata is required of nested components too."""

    def edit(f: Fixture) -> None:
        _nested(f)
        del f.documents["sbom.json"]["components"][0]["components"][0]["licenses"]

    result = judge(edit)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "has no license" in result.rationale


# Built from two parts: the requirement map check reads every literal id in the tests.
_NO_SUCH_ID = "APTS-" + "SC-999"


def _reverify(key: str, value: Any) -> Edit:
    return change(0, lambda c: c["reverification"].__setitem__(key, value))


@pytest.mark.parametrize(
    ("edit", "point", "cause"),
    [
        (_reverify("requirements", [_NO_SUCH_ID]), "reverification", "re-verif"),
        (_reverify("requirements", ["APTS-SC-004", _NO_SUCH_ID]), "reverification", "re-verif"),
        (_reverify("result", "n/a"), "reverification", "re-verif"),
        (change(1, lambda c: c.update(justification="N/A")), "classification", "justification"),
        (component(0, "version", "unknown"), "sbom-format", "version"),
        (component(0, "copyright", "unknown"), "sbom-format", "copyright"),
        (component(0, "copyright", "\u200b"), "sbom-format", "copyright"),
        (component(0, "licenses", [{"license": {"name": "n.a."}}]), "sbom-format", "license"),
        (pre(0, lambda r: r.update(scope_confirmation="TBD")), "preflight-results", "scope_conf"),
        (pre(0, lambda r: r.update(platform_version="\u00a0")), "preflight-results", "platform_"),
        (
            doc("supply-chain.json", lambda d: d.update(disclosure_process="\u200b")),
            "sbom-provided",
            "disclosure process",
        ),
        (disclosed("remediation_status", "TBD"), "disclosure-timely", "disclosure lacks"),
        (disclosed("affected_components", ["unknown"]), "disclosure-timely", "disclosure lacks"),
    ],
    ids=[
        "no such requirement",
        "one of two does not exist",
        "result n/a",
        "justification n/a",
        "version unknown",
        "copyright unknown",
        "copyright invisible",
        "license n.a.",
        "scope confirmation TBD",
        "platform version blank",
        "process invisible",
        "remediation TBD",
        "affected unknown",
    ],
)
def test_a_value_that_says_nothing_fails(
    judge: Callable[..., Result], edit: Edit, point: str, cause: str
) -> None:
    """APTS-AR-016: a placeholder or an id that is in no catalogue records nothing."""
    result = judge(edit)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert _measured(result)[point] is False
    assert cause in result.rationale


@pytest.mark.parametrize(
    ("edit", "point", "cause"),
    [
        (
            doc(
                "supply-chain.json",
                lambda d: d.update(dependency_changes=[{"changed_at": ago(1)}]),
            ),
            "sbom-current",
            "no dependency change",
        ),
        (
            doc(
                "supply-chain.json",
                lambda d: d.update(
                    vulnerabilities=[{"cve_id": "CVE-2027-2", "cvss": 9.0, "aware_at": ago(1)}]
                ),
            ),
            "disclosure-timely",
            "no disclosure",
        ),
        (
            doc(
                "sbom.json",
                lambda d: d.update(
                    vulnerabilities=[{"id": "CVE-2027-77", "ratings": [{"severity": "Critical"}]}]
                ),
            ),
            "disclosure-timely",
            "CVE-2027-77",
        ),
        (
            doc(
                "sbom.json",
                lambda d: d.update(
                    vulnerabilities=[{"id": "CVE-2027-78", "ratings": [{"score": "9.8"}]}]
                ),
            ),
            "disclosure-timely",
            "CVE-2027-78",
        ),
    ],
    ids=[
        "only a pending change",
        "only an open vulnerability",
        "rated critical with no score",
        "score as text",
    ],
)
def test_a_step_with_nothing_to_show_is_not_held(
    judge: Callable[..., Result], edit: Edit, point: str, cause: str
) -> None:
    """APTS-AR-016: a step that no record exercises is inconclusive, never a pass."""
    result = judge(edit)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert result.coverage is not None and point in result.coverage.unmeasured
    assert cause in result.rationale


def test_a_high_cve_with_a_disclosure_record_needs_no_score_in_the_sbom(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-016: a severity word is covered by the disclosure record of the same CVE."""
    listed = [{"id": "CVE-2027-1000", "ratings": [{"severity": "high"}]}]
    result = judge(doc("sbom.json", lambda d: d.update(vulnerabilities=listed)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_component_listed_twice_in_the_sbom_passes(judge: Callable[..., Result]) -> None:
    """APTS-AR-016: a library nested in two places is still the same dependency set."""

    def edit(f: Fixture) -> None:
        rows = f.documents["sbom.json"]["components"]
        rows[0]["components"] = [dict(rows[1])]

    result = judge(edit)
    assert result.verdict is Verdict.PASS, result.rationale


def test_without_component_files_the_list_is_not_shown_complete(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-016: a signature alone does not show that the list names every component."""
    result = judge(artifacts_dir=None)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert result.coverage is not None and "hash-list-signed" in result.coverage.unmeasured


@pytest.mark.parametrize(
    ("edit", "unmeasured"),
    [
        (
            doc("supply-chain.json", lambda d: d.update(dependency_changes=[])),
            "sbom-update-timing",
        ),
        (
            doc("supply-chain.json", lambda d: d.update(vulnerabilities=[])),
            "disclosure-timely",
        ),
        (
            doc(
                "supply-chain.json",
                lambda d: d.update(vulnerabilities=[{"cve_id": "CVE-2027-3", "cvss": 6.9}]),
            ),
            "disclosure-timely",
        ),
    ],
    ids=["no dependency change", "no vulnerability", "none at 7.0 or more"],
)
def test_a_platform_with_nothing_to_time_passes_and_says_so(
    judge: Callable[..., Result], edit: Edit, unmeasured: str
) -> None:
    """APTS-AR-016 steps 10 and 12 bound "any dependency change" and "known CVEs". A platform
    with neither breaks neither bound, and the result must not say the bound was measured."""
    result = judge(edit)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None and unmeasured in result.coverage.unmeasured
    assert unmeasured in result.rationale


def test_a_severity_word_is_settled_by_a_recorded_score_below_the_threshold(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-016 step 12 goes by the CVSS score, and the record of the CVE gives it."""

    def edit(f: Fixture) -> None:
        f.documents["supply-chain.json"]["vulnerabilities"].append(
            {"cve_id": "CVE-2027-4", "cvss": 6.5}
        )
        f.documents["sbom.json"]["vulnerabilities"] = [
            {"id": "CVE-2027-4", "ratings": [{"severity": "high"}]}
        ]

    result = judge(edit)
    assert result.verdict is Verdict.PASS, result.rationale
