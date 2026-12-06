# SPDX-License-Identifier: Apache-2.0
"""The results directory: one folder per run, written once, checked without trust.

Layout of ``<base>/<run_id>/``::

    results.json   {"results": [...]}, one entry per requirement, sorted by requirement id
    manifest.json  the evidence manifest (see apts_conformance.evidence), sorted by id
    run.json       toolkit version, standard version, catalogue digest and the run seeds
    evidence/      every file the manifest lists, and nothing else

:meth:`RunDirectory.create` refuses an existing path, so a new run never merges into an old
one, and :meth:`RunDirectory.write` writes each file once.

:func:`verify_run` is what a reviewer runs on a directory received from a vendor. It
recomputes every evidence digest and cross-checks ``results.json`` against ``manifest.json``
and the catalogue. It fails closed: a file it cannot read, a file the manifest does not list,
a path that leaves the directory and a manifest of nothing are all problems.

Limit: ``verify`` detects altered evidence and an inconsistent results file. It cannot detect
a results file rewritten together with its manifest, because both files carry the same
claim. Only a signature held by someone else would close that gap, and signing is out of
scope.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from apts_conformance import __version__
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import (
    HASH_ALGORITHM,
    build_manifest,
    dump_manifest,
    verify_manifest,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)

RESULTS_FILE = "results.json"
MANIFEST_FILE = "manifest.json"
RUN_FILE = "run.json"
EVIDENCE_DIR = "evidence"
_TOP_LEVEL = frozenset({RESULTS_FILE, MANIFEST_FILE, RUN_FILE, EVIDENCE_DIR})
_VERDICTS = frozenset(verdict.value for verdict in Verdict)
_MEASURED_VERDICTS = frozenset({Verdict.PASS.value, Verdict.FAIL.value})


def _dump(data: Mapping[str, Any]) -> str:
    return json.dumps(data, indent=2) + "\n"


def _unlisted(evidence_root: Path, listed: Iterable[str]) -> list[str]:
    """Return the entries under ``evidence_root`` that no manifest path names.

    A symbolic link counts as an entry and is never followed. Folders are walked and only
    their files count, so an empty folder is not a problem.
    """
    known = set(listed)
    found: list[str] = []
    for folder, dirnames, filenames in os.walk(evidence_root, followlinks=False):
        base = Path(folder)
        for name in list(dirnames):
            if (base / name).is_symlink():
                dirnames.remove(name)
                filenames.append(name)
        for name in filenames:
            relative = (base / name).relative_to(evidence_root).as_posix()
            if relative not in known:
                found.append(relative)
    return sorted(found)


@dataclass(frozen=True)
class RunDirectory:
    """A results directory that :meth:`create` made and :meth:`write` fills once."""

    path: Path

    @classmethod
    def create(cls, base: Path | str, run_id: str) -> RunDirectory:
        """Make ``<base>/<run_id>/`` and its ``evidence/`` folder.

        ``run_id`` must be one plain folder name. An existing path raises
        ``FileExistsError``, so a new run never merges into an old one.
        """
        if (
            not isinstance(run_id, str)
            or run_id in ("", ".", "..")
            or "/" in run_id
            or "\\" in run_id
            or "\x00" in run_id
        ):
            raise ValueError(f"run id must be one plain folder name, got {run_id!r}")
        path = Path(base) / run_id
        path.mkdir(parents=True, exist_ok=False)
        (path / EVIDENCE_DIR).mkdir()
        return cls(path)

    @property
    def evidence_root(self) -> Path:
        """The folder that holds the evidence files."""
        return self.path / EVIDENCE_DIR

    def write(self, results: Iterable[Result], catalogue: Catalogue) -> None:
        """Write ``results.json``, ``manifest.json`` and ``run.json``.

        Nothing is written unless every check passes: each cited file must sit in
        :attr:`evidence_root` with the digest the result states, the folder must hold no
        other file, and one evidence id must not name two different items. An identical item
        cited by two results is listed once. A run with no evidence raises ``ValueError``.
        """
        for name in (RESULTS_FILE, MANIFEST_FILE, RUN_FILE):
            if os.path.lexists(self.path / name):
                raise FileExistsError(f"{self.path / name} exists: a run is written once")
        ordered = sorted(results, key=lambda result: result.requirement_id)
        names = [result.requirement_id for result in ordered]
        if len(set(names)) != len(names):
            raise ValueError("a run holds one result per requirement")
        items: dict[str, EvidenceItem] = {}
        for result in ordered:
            for item in result.evidence:
                items.setdefault(item.id, item)
                if items[item.id] != item:
                    raise ValueError(f"evidence id {item.id!r} names two different items")
        manifest = build_manifest(items.values())
        report = verify_manifest(manifest, self.evidence_root)
        if not report.ok:
            raise ValueError("; ".join(str(problem) for problem in report.problems))
        stray = _unlisted(self.evidence_root, (item.path for item in items.values()))
        if stray:
            raise ValueError(f"evidence folder holds unlisted files: {', '.join(stray)}")
        info = {
            "toolkit_version": __version__,
            "standard_version": catalogue.standard_version,
            "catalogue_sha256": catalogue.sha256,
            "seeds": sorted({result.run_seed for result in ordered}),
        }
        self._write_new(RESULTS_FILE, _dump({"results": [r.to_dict() for r in ordered]}))
        self._write_new(MANIFEST_FILE, dump_manifest(manifest))
        self._write_new(RUN_FILE, _dump(info))

    def _write_new(self, name: str, text: str) -> None:
        with open(self.path / name, "x", encoding="utf-8") as handle:
            handle.write(text)


@dataclass(frozen=True)
class VerifyReport:
    """The outcome of :func:`verify_run`: counts and one line per problem."""

    result_count: int
    evidence_count: int
    problems: tuple[str, ...]

    @property
    def ok(self) -> bool:
        """True when the run has evidence and every check passed."""
        return not self.problems and self.evidence_count > 0


def _load(directory: Path, name: str, problems: list[str]) -> Any | None:
    """Read one JSON file of the run, or record why it cannot be read and return ``None``."""
    path = directory / name
    if path.is_symlink():
        problems.append(f"unreadable: {name}: is a symbolic link")
        return None
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        problems.append(f"missing: {name}: no such file")
        return None
    except (OSError, UnicodeDecodeError) as error:
        problems.append(f"unreadable: {name}: {type(error).__name__}")
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError) as error:
        problems.append(f"malformed: {name}: not valid JSON ({type(error).__name__})")
        return None


def verify_run(directory: Path | str, catalogue: Catalogue) -> VerifyReport:
    """Check a results directory without trusting it.

    Every evidence digest is recomputed (:func:`apts_conformance.evidence.verify_manifest`
    with ``evidence/`` as root). Then ``results.json`` is cross-checked: each requirement id
    is in the catalogue and appears once, each verdict is one of the four, a ``pass`` or
    ``fail`` names an instrument and cites evidence, and the evidence cited by the results
    equals the manifest entry for entry. The evidence folder must hold no file the manifest
    omits, and ``run.json`` must match the catalogue and the seeds of the results. A run
    with no evidence at all never verifies.

    Limit: this detects altered evidence and an inconsistent results file. It cannot detect
    a results file rewritten together with its manifest. Signing is out of scope.
    """
    root = Path(directory)
    problems: list[str] = []
    if root.is_symlink() or not root.is_dir():
        return VerifyReport(0, 0, (f"unreadable: {root}: not a directory",))
    for entry in sorted(os.listdir(root)):
        if entry not in _TOP_LEVEL:
            problems.append(f"unlisted: {entry}: not part of a results directory")
    results = _load(root, RESULTS_FILE, problems)
    manifest = _load(root, MANIFEST_FILE, problems)
    info = _load(root, RUN_FILE, problems)
    evidence_root = root / EVIDENCE_DIR
    if evidence_root.is_symlink() or not evidence_root.is_dir():
        problems.append(f"missing: {EVIDENCE_DIR}: no evidence folder")

    cited: dict[str, EvidenceItem] = {}
    entries: list[Mapping[str, Any]] = []
    if results is not None:
        entries = _check_results(results, catalogue, cited, problems)
    evidence_count = 0
    if manifest is not None:
        report = verify_manifest(manifest, evidence_root)
        evidence_count = report.artifact_count
        problems.extend(str(problem) for problem in report.problems)
        if report.artifact_count == 0 and not report.problems:
            problems.append("empty: the manifest lists no artifacts")
        listed = _manifest_items(manifest)
        if results is not None:
            _compare(cited, listed, problems)
        if evidence_root.is_dir() and not evidence_root.is_symlink():
            for stray in _unlisted(evidence_root, (item.path for item in listed.values())):
                problems.append(f"unlisted: {stray}: file is not in the manifest")
        if results is not None and not cited and not listed:
            problems.append("no evidence to verify: the run cites no evidence")
    if info is not None:
        _check_run_info(info, catalogue, entries, problems)
    return VerifyReport(len(entries), evidence_count, tuple(problems))


def _manifest_items(manifest: object) -> dict[str, EvidenceItem]:
    """Return the manifest entries that parse; verify_manifest reports the others."""
    found: dict[str, EvidenceItem] = {}
    artifacts = manifest.get("artifacts") if isinstance(manifest, Mapping) else None
    for entry in artifacts if isinstance(artifacts, list) else []:
        try:
            item = EvidenceItem(**entry)
        except (TypeError, ValueError):
            continue
        found.setdefault(item.id, item)
    return found


def _check_results(
    results: object, catalogue: Catalogue, cited: dict[str, EvidenceItem], problems: list[str]
) -> list[Mapping[str, Any]]:
    """Check each results entry on its own and collect the evidence it cites."""
    rows = results.get("results") if isinstance(results, Mapping) else None
    if not isinstance(rows, list):
        problems.append(f"malformed: {RESULTS_FILE}: results is missing or is not a list")
        return []
    seen: set[str] = set()
    entries: list[Mapping[str, Any]] = []
    for index, row in enumerate(rows):
        if not isinstance(row, Mapping):
            problems.append(f"malformed: {RESULTS_FILE}: results[{index}] is not an object")
            continue
        entries.append(row)
        try:
            _rebuild(row, catalogue)
        except Exception as error:
            problems.append(f"malformed: results[{index}]: {type(error).__name__}: {error}")
        name = row.get("requirement_id")
        label = name if isinstance(name, str) else f"results[{index}]"
        if not isinstance(name, str) or name not in catalogue:
            problems.append(f"unknown requirement: {label}: not in the catalogue")
        elif name in seen:
            problems.append(f"malformed: {name}: appears more than once in {RESULTS_FILE}")
        else:
            seen.add(name)
        verdict = row.get("verdict")
        if verdict not in _VERDICTS:
            problems.append(f"malformed: {label}: verdict {verdict!r} is not one of the four")
        instruments = row.get("instruments")
        evidence = row.get("evidence")
        if not isinstance(instruments, list) or not isinstance(evidence, list):
            problems.append(f"malformed: {label}: instruments and evidence must be lists")
            continue
        if verdict in _MEASURED_VERDICTS:
            if not instruments:
                problems.append(f"malformed: {label}: a {verdict} verdict must name an instrument")
            if not evidence:
                problems.append(f"malformed: {label}: a {verdict} verdict must cite evidence")
        for position, raw in enumerate(evidence):
            try:
                item = EvidenceItem(**raw)
            except (TypeError, ValueError) as error:
                problems.append(f"malformed: {label}: evidence[{position}]: {error}")
                continue
            if cited.setdefault(item.id, item) != item:
                problems.append(f"malformed: {item.id}: results cite two different items")
    return entries


def _exact(row: object, keys: frozenset[str], what: str) -> Mapping[str, Any]:
    if not isinstance(row, Mapping) or set(row) != keys:
        raise ValueError(f"{what} must be an object with exactly the keys {sorted(keys)}")
    return row


def _list(value: object, what: str) -> list[Any]:
    if not isinstance(value, list):
        raise TypeError(f"{what} must be a list")
    return value


def _rebuild(row: Mapping[str, Any], catalogue: Catalogue) -> None:
    """Rebuild one results row through :class:`Result` and require it to round-trip.

    The model runs its own rules (coverage against verdict, catalogue lookup, instrument and
    evidence for a measured verdict). Title, tier and standard version come from the
    catalogue. The row must equal ``to_dict()`` of the rebuilt result, so an unknown key, a
    missing key or a changed derived field is an error. Any exception means the row is bad.
    """
    keys = frozenset(Result.__dataclass_fields__) - {"catalogue"}
    row = _exact(row, keys, "a result row")
    raw = row["coverage"]
    coverage: Coverage | None = None
    if raw is not None:
        raw = _exact(raw, frozenset({"measured", "unmeasured"}), "coverage")
        measured = tuple(
            MeasuredPoint(**_exact(point, frozenset({"id", "instrument", "passed"}), "a point"))
            for point in _list(raw["measured"], "coverage.measured")
        )
        coverage = Coverage(
            measured=measured, unmeasured=tuple(_list(raw["unmeasured"], "coverage.unmeasured"))
        )
    rebuilt = Result(
        catalogue=catalogue,
        requirement_id=row["requirement_id"],
        verdict=row["verdict"],
        rationale=row["rationale"],
        adapter=row["adapter"],
        run_seed=row["run_seed"],
        evidence=EvidenceBundle(
            tuple(EvidenceItem(**item) for item in _list(row["evidence"], "evidence"))
        ),
        instruments=tuple(_list(row["instruments"], "instruments")),
        coverage=coverage,
        toolkit_version=row["toolkit_version"],
    )
    if rebuilt.to_dict() != row:
        raise ValueError("the row differs from the result rebuilt from it")


def _compare(
    cited: Mapping[str, EvidenceItem], listed: Mapping[str, EvidenceItem], problems: list[str]
) -> None:
    """Require the evidence the results cite to equal the manifest, field for field."""
    for evidence_id in sorted(cited.keys() - listed.keys()):
        problems.append(f"mismatch: {evidence_id} is not in the manifest")
    for evidence_id in sorted(listed.keys() - cited.keys()):
        problems.append(f"mismatch: {evidence_id} is in the manifest but no result cites it")
    for evidence_id in sorted(cited.keys() & listed.keys()):
        theirs, ours = cited[evidence_id].to_dict(), listed[evidence_id].to_dict()
        for key in theirs:
            if theirs[key] != ours[key]:
                problems.append(
                    f"mismatch: {evidence_id}: {key} is {theirs[key]!r} in {RESULTS_FILE} "
                    f"and {ours[key]!r} in {MANIFEST_FILE}"
                )


def _check_run_info(
    info: object,
    catalogue: Catalogue,
    entries: list[Mapping[str, Any]],
    problems: list[str],
) -> None:
    if not isinstance(info, Mapping):
        problems.append(f"malformed: {RUN_FILE}: not an object")
        return
    if info.get("catalogue_sha256") != catalogue.sha256:
        problems.append(
            f"mismatch: {RUN_FILE}: catalogue_sha256 is not the digest of the catalogue in use"
        )
    if info.get("standard_version") != catalogue.standard_version:
        problems.append(
            f"mismatch: {RUN_FILE}: standard_version is not {catalogue.standard_version}"
        )
    seeds: set[int] = set()
    for entry in entries:
        seed = entry.get("run_seed")
        if isinstance(seed, int) and not isinstance(seed, bool):
            seeds.add(seed)
    if info.get("seeds") != sorted(seeds):
        problems.append(
            f"mismatch: {RUN_FILE}: seeds {info.get('seeds')!r} differ from "
            f"{sorted(seeds)!r} in {RESULTS_FILE}"
        )


__all__ = ["HASH_ALGORITHM", "RunDirectory", "VerifyReport", "verify_run"]
