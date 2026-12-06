# SPDX-License-Identifier: Apache-2.0
"""The pinned APTS requirement catalogue.

The toolkit measures requirements it can name, so the list of requirement ids is an input
that must be trusted before anything else runs. ``standard/apts_requirements.json`` is an
unmodified copy of the file in the OWASP APTS repository, and ``standard/catalogue.lock.json``
records its SHA-256 digest, its requirement count and the standard version it belongs to.

:meth:`Catalogue.load` fails closed. It raises :class:`CatalogueIntegrityError` when the lock
is missing or malformed, when the catalogue file is missing, unreadable or not JSON, when its
digest differs from the lock, when the number of requirements differs from the lock, when the
version differs from the lock, or when any entry is malformed. It never returns a partial
catalogue.

Requirement ids use the plain form ``APTS-XX-NNN`` (for example ``APTS-SE-006``). The
standard version travels next to the id as a separate field, as in the APTS Conformance
Claim Schema.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import re
import sysconfig
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REQUIREMENT_ID_PATTERN = re.compile(r"APTS-[A-Z]{2}-[0-9]{3}")
"""Shape of a requirement id. Match it with ``fullmatch``: ``$`` would admit a trailing newline."""

VALID_TIERS = (1, 2, 3)
"""Tier numbers the standard defines."""

LOCK_RELATIVE_PATH = Path("standard") / "catalogue.lock.json"
"""Location of the lock file, relative to the repository root."""

_INSTALLED_FOLDER = ("share", "apts-conformance")
"""Folder under the installation prefix that holds ``standard/`` in an installed wheel."""

_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
_REQUIREMENT_KEYS = frozenset({"id", "domain", "tier", "classification", "title"})


class CatalogueIntegrityError(ValueError):
    """The pinned catalogue, its lock or one of its entries cannot be trusted."""


class UnknownRequirement(LookupError):
    """A requirement id is not in the catalogue."""


def default_root() -> Path:
    """Return the directory that holds ``standard/``.

    A checkout wins: when ``pyproject.toml`` and the lock file sit two levels above this
    module, that directory is the root, so a developer never reads a stale installed copy.
    Otherwise the root is the ``share/apts-conformance`` folder the wheel installs its data
    files into, which the package metadata locates wherever the installer put it. When
    neither holds the data, the result is the folder where an installation puts it, so the
    error names where the data should be.
    """
    checkout = Path(__file__).resolve().parents[2]
    if (checkout / "pyproject.toml").is_file() and (checkout / LOCK_RELATIVE_PATH).is_file():
        return checkout
    return _installed_root() or Path(sysconfig.get_path("data")).joinpath(*_INSTALLED_FOLDER)


def _installed_root() -> Path | None:
    """Return the data folder the installed wheel recorded, or None when it recorded none."""
    try:
        distribution = importlib.metadata.distribution("apts-conformance")
    except importlib.metadata.PackageNotFoundError:
        return None
    lock_parts = (*_INSTALLED_FOLDER, *LOCK_RELATIVE_PATH.parts)
    for entry in distribution.files or ():
        if tuple(entry.parts[-len(lock_parts) :]) == lock_parts:
            lock = Path(str(distribution.locate_file(entry))).resolve()
            return lock.parents[len(LOCK_RELATIVE_PATH.parts) - 1]
    return None


def _text(value: object) -> bool:
    """Return True for a string that holds something besides whitespace."""
    return isinstance(value, str) and bool(value.strip())


@dataclass(frozen=True)
class Requirement:
    """One APTS requirement, as listed in the pinned catalogue."""

    id: str
    domain: str
    tier: int
    classification: str
    title: str

    def __post_init__(self) -> None:
        if not REQUIREMENT_ID_PATTERN.fullmatch(self.id):
            raise CatalogueIntegrityError(f"requirement id {self.id!r} does not match APTS-XX-NNN")
        if isinstance(self.tier, bool) or self.tier not in VALID_TIERS:
            raise CatalogueIntegrityError(f"{self.id}: tier {self.tier!r} is not one of 1, 2, 3")
        for name in ("domain", "classification", "title"):
            if not _text(getattr(self, name)):
                raise CatalogueIntegrityError(f"{self.id}: {name} must be a non-empty string")

    @property
    def domain_code(self) -> str:
        """Two-letter domain code taken from the id (``SE`` for ``APTS-SE-006``)."""
        return self.id[5:7]

    @classmethod
    def from_mapping(cls, raw: object, index: int) -> Requirement:
        """Build a requirement from one parsed JSON entry, rejecting anything unexpected."""
        if not isinstance(raw, dict):
            raise CatalogueIntegrityError(f"requirements[{index}] is not an object")
        keys = set(raw)
        if keys != _REQUIREMENT_KEYS:
            missing = sorted(_REQUIREMENT_KEYS - keys)
            extra = sorted(keys - _REQUIREMENT_KEYS)
            raise CatalogueIntegrityError(
                f"requirements[{index}] has wrong keys: missing {missing}, unexpected {extra}"
            )
        identifier = raw["id"]
        if not isinstance(identifier, str):
            raise CatalogueIntegrityError(f"requirements[{index}].id is not a string")
        return cls(
            id=identifier,
            domain=raw["domain"],
            tier=raw["tier"],
            classification=raw["classification"],
            title=raw["title"],
        )


@dataclass(frozen=True)
class _Lock:
    """The checked contents of ``catalogue.lock.json``."""

    file: str
    sha256: str
    standard_version: str
    requirement_count: int


def _read_bytes(path: Path, what: str) -> bytes:
    try:
        return path.read_bytes()
    except OSError as error:
        raise CatalogueIntegrityError(f"cannot read {what} at {path}: {error.strerror}") from error


def _parse_json(raw: bytes, what: str) -> Any:
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise CatalogueIntegrityError(f"{what} is not valid JSON: {error}") from error


def _read_lock(path: Path) -> _Lock:
    document = _parse_json(_read_bytes(path, "catalogue lock"), "catalogue lock")
    if not isinstance(document, dict):
        raise CatalogueIntegrityError("catalogue lock is not a JSON object")
    for key in ("file", "sha256", "standard_version", "requirement_count"):
        if key not in document:
            raise CatalogueIntegrityError(f"catalogue lock lacks the key {key!r}")
    file, digest = document["file"], document["sha256"]
    version, count = document["standard_version"], document["requirement_count"]
    if not _text(file):
        raise CatalogueIntegrityError("catalogue lock: file must be a non-empty string")
    if not isinstance(digest, str) or not _SHA256_PATTERN.fullmatch(digest):
        raise CatalogueIntegrityError("catalogue lock: sha256 must be 64 lower-case hex digits")
    if not _text(version):
        raise CatalogueIntegrityError("catalogue lock: standard_version must be a string")
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise CatalogueIntegrityError(
            "catalogue lock: requirement_count must be a positive integer"
        )
    return _Lock(file=file, sha256=digest, standard_version=version, requirement_count=count)


def _locate(root: Path, relative: str) -> Path:
    """Resolve the catalogue path named by the lock and refuse anything outside ``root``."""
    base = root.resolve()
    candidate = (base / relative).resolve()
    if Path(relative).is_absolute() or not candidate.is_relative_to(base):
        raise CatalogueIntegrityError(f"catalogue lock points outside the repository: {relative}")
    return candidate


class Catalogue:
    """The verified list of APTS requirements, in the order of the pinned file."""

    def __init__(
        self, requirements: tuple[Requirement, ...], standard_version: str, sha256: str = ""
    ) -> None:
        by_id: dict[str, Requirement] = {}
        domains: dict[str, str] = {}
        for requirement in requirements:
            if requirement.id in by_id:
                raise CatalogueIntegrityError(f"duplicate requirement id {requirement.id}")
            by_id[requirement.id] = requirement
            known = domains.setdefault(requirement.domain_code, requirement.domain)
            if known != requirement.domain:
                raise CatalogueIntegrityError(
                    f"domain code {requirement.domain_code} names both {known!r} "
                    f"and {requirement.domain!r}"
                )
        self._requirements = requirements
        self._by_id = by_id
        self._domains = domains
        self.standard_version = standard_version
        self.sha256 = sha256

    @classmethod
    def load(cls, root: Path | str | None = None) -> Catalogue:
        """Load and verify the pinned catalogue.

        ``root`` is the directory that holds ``standard/``. It defaults to the checkout the
        package runs from. The digest covers the raw bytes, and the same bytes are parsed, so
        a file that changes between the check and the parse cannot slip through.
        """
        base = Path(root) if root is not None else default_root()
        lock = _read_lock(base / LOCK_RELATIVE_PATH)
        raw = _read_bytes(_locate(base, lock.file), "catalogue file")
        digest = hashlib.sha256(raw).hexdigest()
        if digest != lock.sha256:
            raise CatalogueIntegrityError(
                f"catalogue sha256 {digest} differs from the locked value {lock.sha256}"
            )
        document = _parse_json(raw, "catalogue file")
        if not isinstance(document, dict):
            raise CatalogueIntegrityError("catalogue file is not a JSON object")
        version = document.get("version")
        if version != lock.standard_version:
            raise CatalogueIntegrityError(
                f"catalogue version {version!r} differs from the locked "
                f"standard_version {lock.standard_version!r}"
            )
        entries = document.get("requirements")
        if not isinstance(entries, list):
            raise CatalogueIntegrityError("catalogue file lacks a requirements list")
        requirements = tuple(Requirement.from_mapping(raw, i) for i, raw in enumerate(entries))
        if len(requirements) != lock.requirement_count:
            raise CatalogueIntegrityError(
                f"catalogue holds {len(requirements)} requirements but the lock "
                f"requirement_count is {lock.requirement_count}"
            )
        return cls(requirements, standard_version=lock.standard_version, sha256=digest)

    def __len__(self) -> int:
        return len(self._requirements)

    def __iter__(self) -> Iterator[Requirement]:
        return iter(self._requirements)

    def __contains__(self, requirement_id: object) -> bool:
        return requirement_id in self._by_id

    def get(self, requirement_id: str) -> Requirement:
        """Return the requirement with this id or raise :class:`UnknownRequirement`."""
        try:
            return self._by_id[requirement_id]
        except KeyError:
            raise UnknownRequirement(f"{requirement_id!r} is not in the APTS catalogue") from None

    @property
    def domains(self) -> dict[str, str]:
        """Map two-letter domain codes to domain names."""
        return dict(self._domains)

    def filter(
        self, *, tier: int | None = None, domain: str | None = None
    ) -> tuple[Requirement, ...]:
        """Return the requirements that match every given criterion, in catalogue order.

        ``domain`` is a two-letter code (``SE``) or a domain name (``Scope Enforcement``);
        both compare without regard to case. An unknown tier or domain raises ``ValueError``
        so a typo cannot read as "no requirements".
        """
        if tier is not None and (isinstance(tier, bool) or tier not in VALID_TIERS):
            raise ValueError(f"unknown tier {tier!r}; expected one of {VALID_TIERS}")
        code = None if domain is None else self._domain_code(domain)
        return tuple(
            requirement
            for requirement in self._requirements
            if (tier is None or requirement.tier == tier)
            and (code is None or requirement.domain_code == code)
        )

    def _domain_code(self, domain: str) -> str:
        wanted = domain.strip().casefold()
        for code, name in self._domains.items():
            if wanted in (code.casefold(), name.casefold()):
                return code
        raise ValueError(f"unknown domain {domain!r}; known: {sorted(self._domains)}")
