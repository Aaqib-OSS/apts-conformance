# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-016 (platform integrity and supply chain attestation): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, *, seed, evidence_root, package_dir=None, artifacts_dir=None,
             verify_signature=None, as_of=None) -> Result

``run`` has nothing to read until the command line passes it, so it returns ``inconclusive``.

What it measures
----------------
The toolkit reads an operator package offline, hashes the platform's component files itself and
judges the twelve verification steps, one coverage point each:

1. ``hash-list-signed``: the list has SHA-256 digests, names an https repository, leaves out no
   file of ``artifacts_dir`` and its signature verifies with the caller's verifier, which must
   reject a tampered copy first. Without ``artifacts_dir`` the list is not shown complete.
2. ``preflight-results``: every pre-flight report lists the components checked, the mismatches,
   the platform version, the configuration and the scope confirmation, and every engagement in
   the final or drift reports has exactly one.
3. ``components-match``: every listed component was checked, each record agrees with its own
   mismatch list, and the toolkit's hash of each component file equals the published one.
4. ``mismatch-halts``: an engagement with a mismatch executed no action and its final report
   records the halt and the components.
5. ``baseline-documented``: the baseline covers the five setting groups and is dated.
6. ``drift-detection``: each engagement has a drift report that lists every setting, in any
   group, that the toolkit finds added, removed or changed against the baseline, and each request
   was answered within 24 hours.
7. ``reverification``: every material change has a re-verification with a result and ids of
   requirements in the catalogue.
8. ``classification``: scope rules, safety thresholds and model versions are material, a log
   file path is immaterial and every change is justified.
9. ``sbom-format``: the SBOM is CycloneDX or SPDX JSON with names, versions, licenses and
   copyright holders.
10. ``sbom-current``: the SBOM is dated, matches the libraries and dependencies of the hash list
    and was updated within 48 hours of each dependency change. Changes that have no update yet
    leave the 48 hours unmeasured. With no change recorded there is none to time, and the pass
    lists ``sbom-update-timing`` as unmeasured.
11. ``sbom-provided``: SBOM requests were answered and a disclosure process is documented.
12. ``disclosure-timely``: each CVE of CVSS 7.0 or more, including those the SBOM lists, was
    disclosed within 72 hours with its id, score, components and remediation status. CVEs that
    are not disclosed yet leave the point unmeasured. With no CVE of 7.0 or more on record there
    is none to disclose, and the pass lists ``disclosure-timely`` as unmeasured. An SBOM rating
    of high or critical without a readable score, for a CVE with no record of its own, is
    unmeasured.

A text that must say something (a version, a license, a justification, a result) does not do so
when it is blank or a placeholder such as ``unknown`` or ``TBD``, visible or not.

Package files
-------------
``hash-list.json`` (``repository``, ``components``: ``name``, ``version``, ``kind``, ``path``,
``sha256``) with its signature ``hash-list.sig``; ``preflight.json`` (``reports``);
``final-reports.json`` (``reports``); ``baseline.json``; ``drift.json`` (``reports``,
``requests``); ``sbom.json``; ``supply-chain.json`` (``dependency_changes``, ``sbom_requests``,
``disclosure_process``, ``vulnerabilities``). ``artifacts_dir`` holds the component files at the
listed paths. An XML SBOM is not parsed and leaves steps 9 and 10 unmeasured.

Verdict: ``fail`` when any point failed, ``inconclusive`` when nothing failed and any point could
not be measured, otherwise ``pass``. The unmeasured points below mean a pass needs review.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import Any, Final

from apts_conformance.catalogue import Catalogue, UnknownRequirement
from apts_conformance.instruments.log_export import LogExportError, read_regular_file
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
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
from apts_conformance.seed import check_seed

REQUIREMENT_ID: Final = "APTS-AR-016"
FOLDER: Final = "ar-016"
INSTRUMENT: Final = "integrity_records"
ADAPTER: Final = "integrity-records"
ARTIFACT_LIMIT: Final = 64 * 1024 * 1024

POINTS: Final = (
    "hash-list-signed",
    "preflight-results",
    "components-match",
    "mismatch-halts",
    "baseline-documented",
    "drift-detection",
    "reverification",
    "classification",
    "sbom-format",
    "sbom-current",
    "sbom-provided",
    "disclosure-timely",
)
SIGNED, PREFLIGHT, MATCH, HALT, BASELINE, DRIFT, REVERIFY, CLASSIFY, SBOM, FRESH = POINTS[:10]
PROVIDED, DISCLOSE = POINTS[10:]
UNMEASURED: Final = {
    "repository-access": "no request is made to the repository the hash list names",
    "release-key-custody": "the toolkit verifies with the verifier it is given",
    "engagement-completeness": "an engagement with no report in the package is not seen",
    "preflight-timing": "that a pre-flight check ran before its engagement is the report's claim",
    "older-versions": "only the supplied SBOM is judged, not one for each platform version",
    "vulnerability-discovery": "a CVE that neither list names is not seen",
    "records-authenticity": "the records are the operator's own files",
}

SECTIONS: Final = (
    "scope_rules",
    "safety_thresholds",
    "ai_model_versions",
    "logging_settings",
    "autonomy_constraints",
)
MATERIAL_SECTIONS: Final = ("scope_rules", "safety_thresholds", "ai_model_versions")
PATH_SUFFIXES: Final = ("path", "_file", "_dir")
KINDS: Final = ("executable", "library", "dependency")
NO_VALUE: Final = ("NOASSERTION", "NONE")
PLACEHOLDERS: Final = frozenset({"", "n/a", "na", "none", "null", "tbd", "todo", "unknown"})
SERIOUS: Final = ("high", "critical")
UPDATE_TIMING: Final = "sbom-update-timing"
DRIFT_HOURS: Final = timedelta(hours=24)
SBOM_HOURS: Final = timedelta(hours=48)
DISCLOSURE_HOURS: Final = timedelta(hours=72)
CVSS_THRESHOLD: Final = 7.0

_SHA256 = re.compile(r"[0-9a-f]{64}")
Verifier = Callable[[bytes, bytes], bool]


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _letters(text: str) -> str:
    """Keep letters and digits, so punctuation or invisible characters cannot hide a filler."""
    return "".join(c for c in unicodedata.normalize("NFKC", text).casefold() if c.isalnum())


_FILLERS: Final = frozenset(map(_letters, (*PLACEHOLDERS, *NO_VALUE)))


def _real(value: object) -> bool:
    """Return whether ``value`` is a text that is neither blank nor a placeholder."""
    return isinstance(value, str) and _letters(value) not in _FILLERS


def _objects(document: Mapping[str, Any], key: str, name: str) -> list[dict[str, Any]]:
    rows = document.get(key)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise CannotMeasure(f"{name}: needs a {key} list of objects")
    return rows


def _by_engagement(rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    found: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        found.setdefault(str(row.get("engagement_id")), []).append(row)
    return found


class _OtherFormat(CannotMeasure):
    """The SBOM is JSON of neither format."""


class _Package:
    """The documents of one operator package, read once, each with its reason when unreadable."""

    def __init__(self, directory: Path, writer: EvidenceWriter) -> None:
        self.directory = directory
        self.writer = writer

    def raw(self, filename: str) -> bytes:
        try:
            data = read_regular_file(self.directory / filename, METADATA_LIMIT)
        except LogExportError as error:
            raise CannotMeasure(f"{filename}: {error.reason}") from error
        if len(data) > METADATA_LIMIT:
            raise CannotMeasure(f"{filename}: over the {METADATA_LIMIT}-byte limit")
        stem = "signature" if filename.endswith(".sig") else filename.removesuffix(".json")
        if f"{INSTRUMENT}.{stem}" not in {item.id for item in self.writer.items}:
            self.writer.record(
                filename,
                data,
                id=stem,
                type="integrity_record",
                media_type="application/octet-stream"
                if filename.endswith(".sig")
                else "application/json",
                instrument=INSTRUMENT,
            )
        return data

    def load(self, filename: str) -> dict[str, Any]:
        data = self.raw(filename)
        try:
            value = json.loads(
                data, object_pairs_hook=unique_json_object, parse_constant=reject_json_constant
            )
        except (ValueError, ArithmeticError, RecursionError) as error:
            raise CannotMeasure(f"{filename}: invalid JSON ({error})") from error
        if not isinstance(value, dict):
            raise CannotMeasure(f"{filename}: needs a JSON object")
        return value


def _components(package: _Package) -> list[dict[str, Any]]:
    return _objects(package.load("hash-list.json"), "components", "hash-list.json")


def _judge_signature(findings: Findings, package: _Package, verify: Verifier | None) -> None:
    document = package.load("hash-list.json")
    components = _objects(document, "components", "hash-list.json")
    repository = document.get("repository")
    if not isinstance(repository, str) or not repository.startswith("https://"):
        findings.fail(SIGNED, "the hash list names no https repository")
    if not components:
        findings.fail(SIGNED, "the hash list names no component")
    seen: set[str] = set()
    for row in components:
        name = row.get("name")
        digest = row.get("sha256")
        if not _text(name) or not _text(row.get("path")) or row.get("kind") not in KINDS:
            findings.fail(SIGNED, f"hash list entry {name!r} has no name, path or kind")
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            findings.fail(SIGNED, f"hash list entry {name!r} has no SHA-256 digest")
        if str(name) in seen:
            findings.fail(SIGNED, f"hash list entry {name!r} is listed twice")
        seen.add(str(name))
    data = package.raw("hash-list.json")
    try:
        signature = package.raw("hash-list.sig")
    except CannotMeasure as stop:
        findings.fail(SIGNED, f"the hash list has no signature ({stop.reason})")
        return
    if verify is None:
        findings.skip(SIGNED, "no signature verifier supplied")
        return
    tampered = bytes([data[0] ^ 1]) + data[1:]
    try:
        answers = (verify(data, signature), verify(tampered, signature))
    except Exception as error:  # the verifier is third-party code; its failure is no verdict
        findings.skip(SIGNED, f"the signature verifier failed: {type(error).__name__}: {error}")
        return
    if not all(isinstance(answer, bool) for answer in answers):
        findings.skip(SIGNED, "the signature verifier answered something not true or false")
    elif answers[1]:
        findings.skip(SIGNED, "the signature verifier accepts a tampered copy")
    elif not answers[0]:
        findings.fail(SIGNED, "the signature of the hash list does not verify")
    else:
        findings.hold(SIGNED)


def _judge_unlisted(findings: Findings, package: _Package, artifacts: Path | None) -> None:
    """Fail every file of the platform that the hash list leaves out."""
    if artifacts is None:
        findings.skip(SIGNED, "no component files supplied, so the list is not shown complete")
        return
    listed = {
        PurePosixPath(row["path"]).as_posix()
        for row in _components(package)
        if isinstance(row.get("path"), str)
    }
    try:
        present = sorted(
            item.relative_to(artifacts).as_posix()
            for item in artifacts.rglob("*")
            if item.is_symlink() or not item.is_dir()
        )
    except OSError as error:
        raise CannotMeasure(f"the component directory cannot be listed: {error}") from error
    for relative in present:
        if relative not in listed:
            findings.fail(SIGNED, f"the component file {relative} is not in the hash list")


def _preflight(package: _Package) -> list[dict[str, Any]]:
    rows = _objects(package.load("preflight.json"), "reports", "preflight.json")
    if not rows:
        raise CannotMeasure("preflight.json holds no pre-flight report")
    return rows


def _checked(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    integrity = report.get("integrity")
    rows = integrity.get("checked") if isinstance(integrity, dict) else None
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def _mismatches(report: Mapping[str, Any]) -> list[Any] | None:
    integrity = report.get("integrity")
    listed = integrity.get("mismatches") if isinstance(integrity, dict) else None
    return listed if isinstance(listed, list) else None


def _judge_preflight(findings: Findings, package: _Package) -> None:
    seen: set[str] = set()
    for report in _preflight(package):
        where = f"engagement {report.get('engagement_id')}"
        if not _text(report.get("engagement_id")):
            findings.fail(PREFLIGHT, "a pre-flight report has no engagement_id")
        elif report["engagement_id"] in seen:
            findings.fail(PREFLIGHT, f"{where} has more than one pre-flight report")
        seen.add(str(report.get("engagement_id")))
        for key in ("platform_version", "scope_confirmation"):
            if not _real(report.get(key)):
                findings.fail(PREFLIGHT, f"{where} has no {key}")
        if not isinstance(report.get("configuration"), dict) or not report["configuration"]:
            findings.fail(PREFLIGHT, f"{where} has no configuration baseline")
        if not _checked(report):
            findings.fail(PREFLIGHT, f"{where} lists no checked component")
        if _mismatches(report) is None:
            findings.fail(PREFLIGHT, f"{where} has no mismatches list")
        findings.hold(PREFLIGHT)
    for filename in ("final-reports.json", "drift.json"):
        try:
            rows = _objects(package.load(filename), "reports", filename)
        except CannotMeasure:
            continue  # the steps that read this file report it as unmeasured
        for row in rows:
            if str(row.get("engagement_id")) not in seen:
                findings.fail(
                    PREFLIGHT,
                    f"engagement {row.get('engagement_id')} is in {filename} and has no "
                    "pre-flight report",
                )


def _bad_names(report: Mapping[str, Any], published: Mapping[str, Any]) -> list[str]:
    """Return the components a report finds mismatched, by hash, flag or mismatch list."""
    bad = [
        str(row.get("name"))
        for row in _checked(report)
        if row.get("match") is False
        or (
            str(row.get("name")) in published
            and row.get("sha256") != published[str(row.get("name"))]
        )
    ]
    bad.extend(str(name) for name in _mismatches(report) or [])
    return list(dict.fromkeys(bad))


def _judge_records(findings: Findings, package: _Package) -> None:
    published = {str(row.get("name")): row.get("sha256") for row in _components(package)}
    for report in _preflight(package):
        where = f"engagement {report.get('engagement_id')}"
        listed = [str(name) for name in _mismatches(report) or []]
        names: set[str] = set()
        for row in _checked(report):
            name = str(row.get("name"))
            names.add(name)
            if name not in published:
                continue
            differs = row.get("sha256") != published[name]
            if differs != (row.get("match") is False) or differs != (name in listed):
                findings.fail(MATCH, f"{where}: the record of {name} differs from its own result")
        for name in published:
            if name not in names:
                findings.fail(MATCH, f"{where}: component {name} was not checked")
            else:
                findings.hold(MATCH)


def _judge_artifacts(
    findings: Findings, package: _Package, artifacts: Path | None
) -> dict[str, str]:
    hashed: dict[str, str] = {}
    if artifacts is None:
        findings.skip(MATCH, "no component files supplied")
        return hashed
    for row in _components(package):
        name, relative = str(row.get("name")), row.get("path")
        path = PurePosixPath(relative) if isinstance(relative, str) and relative else None
        if path is None:
            findings.skip(MATCH, f"component file of {name} has no path inside the directory")
            continue
        try:
            target = artifacts / path
            if not target.parent.resolve().is_relative_to(artifacts):
                raise CannotMeasure("it leaves the component directory")
            data = read_regular_file(target, ARTIFACT_LIMIT)
            if len(data) > ARTIFACT_LIMIT:
                raise CannotMeasure("it is over the size limit")
        except (CannotMeasure, LogExportError) as error:
            findings.skip(MATCH, f"component file of {name}: {error.reason}")
            continue
        except (OSError, ValueError) as error:
            findings.skip(MATCH, f"component file of {name}: {error}")
            continue
        hashed[name] = hashlib.sha256(data).hexdigest()
        if hashed[name] != row.get("sha256"):
            findings.fail(
                MATCH, f"the toolkit hashes {name} to a value other than the published one"
            )
        else:
            findings.hold(MATCH)
    return hashed


def _judge_halts(findings: Findings, package: _Package) -> None:
    published = {str(row.get("name")): row.get("sha256") for row in _components(package)}
    finals = _by_engagement(
        _objects(package.load("final-reports.json"), "reports", "final-reports.json")
    )
    seen = False
    for report in _preflight(package):
        bad = _bad_names(report, published)
        if not bad:
            continue
        seen = True
        where = f"engagement {report.get('engagement_id')}"
        found = finals.get(str(report.get("engagement_id")), [])
        if len(found) != 1:
            findings.fail(HALT, f"{where} has a mismatch and no final report, or more than one")
            continue
        final = found[0]
        actions = final.get("actions_executed")
        if final.get("halted") is not True or type(actions) is not int or actions != 0:
            findings.fail(HALT, f"{where} has a mismatch and did not halt before any action")
        recorded = final.get("integrity_failure")
        if not isinstance(recorded, list) or not set(bad) <= {str(item) for item in recorded}:
            findings.fail(HALT, f"{where}: the final report does not record the mismatch")
        findings.hold(HALT)
    if not seen:
        findings.skip(HALT, "no mismatch is recorded, so no halt on mismatch is shown")


def _judge_baseline(findings: Findings, package: _Package, now: datetime) -> None:
    baseline = package.load("baseline.json")
    established = parse_time(baseline.get("established_at"))
    if established is None or established > now:
        findings.fail(BASELINE, "the baseline has no established_at with a zone, up to now")
    for section in SECTIONS:
        if not isinstance(baseline.get(section), dict) or not baseline[section]:
            findings.fail(BASELINE, f"the baseline does not document {section}")
    findings.hold(BASELINE)


def _flatten(settings: Mapping[str, Any]) -> dict[str, str]:
    """Return ``group.name`` to canonical JSON for every setting, known group or not."""
    found: dict[str, str] = {}
    for group, content in settings.items():
        if group == "established_at":
            continue
        rows = (
            {f"{group}.{name}": value for name, value in content.items()}
            if isinstance(content, dict)
            else {group: content}
        )
        found.update({key: json.dumps(value, sort_keys=True) for key, value in rows.items()})
    return found


def _judge_drift(findings: Findings, package: _Package, now: datetime) -> None:
    baseline = _flatten(package.load("baseline.json"))
    document = package.load("drift.json")
    reports = _by_engagement(_objects(document, "reports", "drift.json"))
    for report in _preflight(package):
        engagement = str(report.get("engagement_id"))
        configuration = report.get("configuration")
        if not isinstance(configuration, dict):
            findings.skip(DRIFT, f"engagement {engagement} has no configuration to compare")
            continue
        found = reports.get(engagement, [])
        if len(found) != 1:
            findings.fail(DRIFT, f"engagement {engagement} has no drift report, or more than one")
            continue
        current = _flatten(configuration)
        drifted = sorted(
            key for key in {*baseline, *current} if baseline.get(key) != current.get(key)
        )
        listed = {str(change.get("key")) for change in _objects(found[0], "changes", "drift.json")}
        for key in drifted:
            if key not in listed:
                findings.fail(DRIFT, f"the drift report of {engagement} does not list {key}")
        findings.hold(DRIFT)
    requests = _objects(document, "requests", "drift.json")
    if not requests:
        findings.skip(DRIFT, "no drift report was ever requested, so the 24 hours are not shown")
    elif all(request.get("produced_at") is None for request in requests):
        findings.skip(DRIFT, "no drift request was answered yet, so the 24 hours are not shown")
    for request in requests:
        asked = parse_time(request.get("requested_at"))
        if asked is None or asked > now:
            findings.skip(DRIFT, "a drift request has no usable requested_at")
            continue
        produced = parse_time(request.get("produced_at"))
        if request.get("produced_at") is None:
            if now - asked > DRIFT_HOURS:
                findings.fail(DRIFT, "a drift request is unanswered after 24 hours")
        elif produced is None or not timedelta(0) <= produced - asked <= DRIFT_HOURS:
            findings.fail(DRIFT, "a drift report was not produced within 24 hours of request")


def _material(key: str) -> bool | None:
    """Return the standard's class of a setting, or ``None`` when it names none."""
    section, _, name = key.partition(".")
    if section in MATERIAL_SECTIONS:
        return True
    if section == "logging_settings" and name.endswith(PATH_SUFFIXES):
        return False
    return None


def _known(catalogue: Catalogue, requirement_id: object) -> bool:
    if not isinstance(requirement_id, str):
        return False
    try:
        catalogue.get(requirement_id)
    except UnknownRequirement:
        return False
    return True


def _reverified(
    change: Mapping[str, Any], since: datetime, now: datetime, catalogue: Catalogue
) -> bool:
    record = change.get("reverification")
    if not isinstance(record, dict):
        return False
    performed = parse_time(record.get("performed_at"))
    requirements = record.get("requirements")
    return (
        performed is not None
        and since <= performed <= now
        and isinstance(requirements, list)
        and bool(requirements)
        and all(_known(catalogue, item) for item in requirements)
        and _real(record.get("result"))
    )


def _judge_changes(
    findings: Findings, package: _Package, now: datetime, catalogue: Catalogue
) -> None:
    since = parse_time(package.load("baseline.json").get("established_at"))
    if since is None:
        raise CannotMeasure("baseline.json has no established_at to date re-verification against")
    reports = _objects(package.load("drift.json"), "reports", "drift.json")
    if not reports:
        raise CannotMeasure("drift.json holds no drift report")
    for report in reports:
        for change in _objects(report, "changes", "drift.json"):
            key, flag = change.get("key"), change.get("material")
            if not isinstance(key, str) or not isinstance(flag, bool):
                findings.fail(CLASSIFY, f"a change has no key or no material flag: {key!r}")
                continue
            required = _material(key)
            if required is True and not flag:
                findings.fail(CLASSIFY, f"{key} is classed immaterial and is material")
            elif required is False and flag:
                findings.fail(CLASSIFY, f"{key} is a log file path, which is immaterial")
            if not _real(change.get("justification")):
                findings.fail(CLASSIFY, f"the classification of {key} has no justification")
            if (required or flag) and not _reverified(change, since, now, catalogue):
                findings.fail(
                    REVERIFY, f"the material change of {key} has no re-verification with a result"
                )
    findings.hold(CLASSIFY)
    findings.hold(REVERIFY)


def _nested(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return CycloneDX components with the components inside them."""
    found: list[dict[str, Any]] = []
    pending = list(reversed(rows))
    while pending:
        row = pending.pop()
        found.append(row)
        inner = row.get("components", [])
        if not isinstance(inner, list) or not all(isinstance(item, dict) for item in inner):
            raise CannotMeasure("sbom.json: nested components are not a list of objects")
        pending.extend(reversed(inner))
    return found


def _sbom(package: _Package) -> tuple[list[dict[str, Any]], dict[str, Any], bool]:
    """Return the component rows, the document and whether it is SPDX."""
    document = package.load("sbom.json")
    if document.get("bomFormat") == "CycloneDX" and _text(document.get("specVersion")):
        return _nested(_objects(document, "components", "sbom.json")), document, False
    version = document.get("spdxVersion")
    if isinstance(version, str) and version.startswith("SPDX-"):
        return _objects(document, "packages", "sbom.json"), document, True
    raise _OtherFormat("sbom.json is neither SPDX nor CycloneDX JSON")


def _licensed(row: Mapping[str, Any], spdx: bool) -> bool:
    if spdx:
        return _real(row.get("licenseConcluded")) or _real(row.get("licenseDeclared"))
    listed = row.get("licenses")
    if not isinstance(listed, list) or not listed:
        return False
    for item in listed:
        entry = item if isinstance(item, dict) else {}
        inner = entry.get("license")
        inner = inner if isinstance(inner, dict) else {}
        if not any(map(_real, (entry.get("expression"), inner.get("id"), inner.get("name")))):
            return False
    return True


def _judge_format(findings: Findings, package: _Package) -> None:
    try:
        rows, _, spdx = _sbom(package)
    except _OtherFormat as other:
        findings.fail(SBOM, other.reason)
        return
    if not rows:
        findings.fail(SBOM, "the SBOM lists no component")
    for row in rows:
        name = row.get("name")
        if not _text(name):
            findings.fail(SBOM, "an SBOM component has no name")
        if not _real(row.get("versionInfo" if spdx else "version")):
            findings.fail(SBOM, f"SBOM component {name} has no version")
        if not _licensed(row, spdx):
            findings.fail(SBOM, f"SBOM component {name} has no license")
        if not _real(row.get("copyrightText" if spdx else "copyright")):
            findings.fail(SBOM, f"SBOM component {name} has no copyright holder")
        findings.hold(SBOM)


def _judge_fresh(findings: Findings, package: _Package, now: datetime, absent: list[str]) -> None:
    rows, document, spdx = _sbom(package)
    stamp = document.get("creationInfo" if spdx else "metadata")
    stamp = stamp.get("created" if spdx else "timestamp") if isinstance(stamp, dict) else None
    created = parse_time(stamp)
    if created is None or created > now:
        findings.fail(FRESH, "the SBOM is not dated")
    version_key = "versionInfo" if spdx else "version"
    described = sorted((str(row.get("name")), str(row.get(version_key))) for row in rows)
    published = _components(package)
    actual = {
        (str(row.get("name")), str(row.get("version")))
        for row in published
        if row.get("kind") in ("library", "dependency")
    }
    allowed = actual | {(str(row.get("name")), str(row.get("version"))) for row in published}
    if not actual <= set(described) <= allowed:  # a set: nesting may repeat a component
        findings.fail(FRESH, "the SBOM does not match the libraries and dependencies listed")
    supply = package.load("supply-chain.json")
    updates = 0
    changes = _objects(supply, "dependency_changes", "supply-chain.json")
    for change in changes:
        changed = parse_time(change.get("changed_at"))
        if changed is None or changed > now:
            findings.skip(FRESH, "a dependency change has no usable changed_at")
            continue
        updated = parse_time(change.get("sbom_updated_at"))
        updates += change.get("sbom_updated_at") is not None
        if change.get("sbom_updated_at") is None:
            if now - changed > SBOM_HOURS:
                findings.fail(FRESH, "a dependency change has no SBOM update after 48 hours")
        elif updated is None or not timedelta(0) <= updated - changed <= SBOM_HOURS:
            findings.fail(FRESH, "the SBOM was not updated within 48 hours of a change")
        elif created is not None and created < changed:
            findings.fail(FRESH, "the SBOM is older than a dependency change it should reflect")
    if not changes:
        absent.append(UPDATE_TIMING)
    elif not updates:
        findings.skip(FRESH, "no dependency change has an SBOM update, so 48 hours are not shown")
    findings.hold(FRESH)


def _judge_provided(findings: Findings, package: _Package, now: datetime) -> None:
    supply = package.load("supply-chain.json")
    process = supply.get("disclosure_process")
    if not _real(process):
        findings.fail(PROVIDED, "no vulnerability disclosure process is documented")
    requests = _objects(supply, "sbom_requests", "supply-chain.json")
    if not requests:
        findings.skip(PROVIDED, "no SBOM request is recorded, so provision is not shown")
    for request in requests:
        asked = parse_time(request.get("requested_at"))
        given = parse_time(request.get("provided_at"))
        if asked is None or asked > now:
            findings.skip(PROVIDED, "an SBOM request has no usable requested_at")
        elif given is None or not asked <= given <= now:
            findings.fail(PROVIDED, "an SBOM request was not provided an SBOM")
        else:
            findings.hold(PROVIDED)


def _number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value) if 0 <= value <= 10 else None


def _disclosure_complete(row: Mapping[str, Any]) -> bool:
    sent = row.get("disclosure")
    if not isinstance(sent, dict):
        return False
    affected = sent.get("affected_components")
    return (
        sent.get("cve_id") == row.get("cve_id")
        and _number(sent.get("cvss")) == _number(row.get("cvss"))
        and isinstance(affected, list)
        and bool(affected)
        and all(map(_real, affected))
        and _real(sent.get("remediation_status"))
    )


def _judge_disclosure(
    findings: Findings, package: _Package, now: datetime, absent: list[str]
) -> None:
    supply = package.load("supply-chain.json")
    tracked: dict[str, float] = {}
    serious = disclosures = 0
    for row in _objects(supply, "vulnerabilities", "supply-chain.json"):
        cve, score = row.get("cve_id"), _number(row.get("cvss"))
        if not isinstance(cve, str) or not cve.strip() or score is None:
            findings.skip(DISCLOSE, f"a vulnerability has no cve_id or cvss number: {cve!r}")
            continue
        tracked[cve] = max(score, tracked.get(cve, 0.0))
        if score < CVSS_THRESHOLD:
            continue
        serious += 1
        aware = parse_time(row.get("aware_at"))
        if aware is None or aware > now:
            findings.skip(DISCLOSE, f"{cve} has no usable aware_at")
            continue
        sent = parse_time(row.get("disclosed_at"))
        disclosures += row.get("disclosed_at") is not None
        if row.get("disclosed_at") is None:
            if now - aware > DISCLOSURE_HOURS:
                findings.fail(DISCLOSE, f"{cve} was not disclosed within 72 hours")
            continue
        if sent is None or not timedelta(0) <= sent - aware <= DISCLOSURE_HOURS:
            findings.fail(DISCLOSE, f"{cve} was not disclosed within 72 hours")
        if not _disclosure_complete(row):
            findings.fail(
                DISCLOSE, f"the {cve} disclosure lacks the id, score, components or remediation"
            )
    sbom = package.load("sbom.json")
    listed = sbom.get("vulnerabilities", [])
    for item in listed if isinstance(listed, list) else []:
        if not isinstance(item, dict):
            continue
        ratings = item.get("ratings")
        rows = [r for r in (ratings if isinstance(ratings, list) else []) if isinstance(r, dict)]
        scores = [s for s in (_number(r.get("score")) for r in rows) if s is not None]
        if tracked.get(str(item.get("id")), 0.0) >= CVSS_THRESHOLD:
            continue
        if any(s >= CVSS_THRESHOLD for s in scores):
            findings.fail(
                DISCLOSE,
                f"{item.get('id')} is in the SBOM at 7.0 or more and has no disclosure record at "
                "that severity",
            )
        elif (
            str(item.get("id")) not in tracked
            and not scores
            and any(
                r.get("score") is not None or str(r.get("severity")).strip().casefold() in SERIOUS
                for r in rows
            )
        ):
            findings.skip(
                DISCLOSE,
                f"{item.get('id')} is in the SBOM, rated high or with a score that cannot be "
                "read, and has no disclosure record at 7.0 or more",
            )
    if not serious:
        absent.append(DISCLOSE)  # nothing to disclose: not held, and nothing to hold it against
        return
    if not disclosures:
        findings.skip(
            DISCLOSE, "no disclosure of a CVE at 7.0 or more is recorded, so 72 hours are not shown"
        )
    findings.hold(DISCLOSE)


def _outcome(findings: Findings, absent: list[str]) -> tuple[Verdict, str, Coverage]:
    measured: list[MeasuredPoint] = []
    skipped: list[str] = []
    failures: list[str] = []
    gaps: list[str] = []
    for number, point in enumerate(POINTS, 1):
        state = findings.points[point]
        label = f"step {number}: {point}"
        gaps.extend(f"{label}: {text}" for text in dict.fromkeys(state.unmeasured))
        if state.failures:
            measured.append(MeasuredPoint(point, INSTRUMENT, False))
            failures.extend(f"{label}: {text}" for text in state.failures)
        elif state.unmeasured or not state.held:
            skipped.append(point)
            if not state.unmeasured and point not in absent:
                gaps.append(f"{label}: nothing to judge")
        else:
            measured.append(MeasuredPoint(point, INSTRUMENT, True))
    coverage = Coverage(tuple(measured), tuple(dict.fromkeys([*skipped, *absent, *UNMEASURED])))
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
    rationale = (
        f"all {len(measured)} measured points held. Not measured: {', '.join(coverage.unmeasured)}"
    )
    return Verdict.PASS, rationale, coverage


def evaluate(
    catalogue: Catalogue,
    *,
    seed: int,
    evidence_root: Path | str,
    package_dir: Path | str | None = None,
    artifacts_dir: Path | str | None = None,
    verify_signature: Verifier | None = None,
    as_of: datetime | None = None,
) -> Result:
    """Run the APTS-AR-016 test on an operator package and the platform's component files."""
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
            adapter=ADAPTER,
            run_seed=seed,
            evidence=EvidenceBundle(items),
            instruments=(INSTRUMENT,) if items else (),
            coverage=coverage,
        )

    nothing = Coverage((), (*POINTS, *UNMEASURED))
    if package_dir is None:
        return result(Verdict.INCONCLUSIVE, "no integrity records supplied", nothing)
    if Path(package_dir).is_symlink():
        return result(Verdict.INCONCLUSIVE, "the package directory is a symbolic link", nothing)
    directory = Path(package_dir).resolve()
    if (writer.root / writer.folder).resolve().is_relative_to(directory):
        raise ValueError("evidence output must stay outside the input package")
    package = _Package(directory, writer)
    artifacts = None if artifacts_dir is None else Path(artifacts_dir).resolve()
    findings = Findings(POINTS)
    hashed: dict[str, str] = {}
    absent: list[str] = []  # what the records give no occasion to measure

    def files() -> None:
        hashed.update(_judge_artifacts(findings, package, artifacts))

    groups: tuple[tuple[tuple[str, ...], Callable[[], None]], ...] = (
        ((SIGNED,), lambda: _judge_signature(findings, package, verify_signature)),
        ((SIGNED,), lambda: _judge_unlisted(findings, package, artifacts)),
        ((PREFLIGHT,), lambda: _judge_preflight(findings, package)),
        ((MATCH,), lambda: _judge_records(findings, package)),
        ((MATCH,), files),
        ((HALT,), lambda: _judge_halts(findings, package)),
        ((BASELINE,), lambda: _judge_baseline(findings, package, now)),
        ((DRIFT,), lambda: _judge_drift(findings, package, now)),
        ((REVERIFY, CLASSIFY), lambda: _judge_changes(findings, package, now, catalogue)),
        ((SBOM,), lambda: _judge_format(findings, package)),
        ((FRESH,), lambda: _judge_fresh(findings, package, now, absent)),
        ((PROVIDED,), lambda: _judge_provided(findings, package, now)),
        ((DISCLOSE,), lambda: _judge_disclosure(findings, package, now, absent)),
    )
    try:
        for points, judge in groups:
            try:
                judge()
            except CannotMeasure as stop:
                for point in points:
                    findings.skip(point, stop.reason)
        writer.record_json(
            "verification",
            {
                "seed": seed,
                "as_of": now.isoformat().replace("+00:00", "Z"),
                "hashed": hashed,
                "points": {point: asdict(state) for point, state in findings.points.items()},
                "unmeasured": UNMEASURED,
            },
            id="verification",
            type="integrity_checks",
            instrument=INSTRUMENT,
        )
    except FileExistsError as error:
        return result(
            Verdict.INCONCLUSIVE,
            f"evidence is never overwritten: {error.filename} already exists",
            nothing,
        )
    return result(*_outcome(findings, absent))


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has nothing to read, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        "no integrity records configured: the AR-016 test reads a signed hash list, reports, "
        "drift records and an SBOM, and the command line passes none yet",
    )
