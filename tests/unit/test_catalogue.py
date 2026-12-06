# SPDX-License-Identifier: Apache-2.0
"""Tests for the pinned catalogue loader."""

from __future__ import annotations

import dataclasses
import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from apts_conformance.catalogue import (
    REQUIREMENT_ID_PATTERN,
    Catalogue,
    CatalogueIntegrityError,
    Requirement,
    UnknownRequirement,
)


def _raw_requirements(root: Path) -> list[dict[str, Any]]:
    """Read the requirement list straight from the pinned JSON, bypassing the loader."""
    document = json.loads((root / "standard" / "apts_requirements.json").read_text("utf-8"))
    requirements: list[dict[str, Any]] = document["requirements"]
    return requirements


def _rewrite_catalogue(root: Path, mutate: Callable[[dict[str, Any]], None]) -> None:
    """Mutate the catalogue document and update the lock digest to match.

    The digest check passes afterwards, so a test that uses this helper exercises the
    structural checks and not the hash check.
    """
    path = root / "standard" / "apts_requirements.json"
    document = json.loads(path.read_text("utf-8"))
    mutate(document)
    payload = json.dumps(document, indent=2).encode("utf-8")
    path.write_bytes(payload)
    _rewrite_lock(root, lambda lock: lock.update(sha256=hashlib.sha256(payload).hexdigest()))


def _rewrite_lock(root: Path, mutate: Callable[[dict[str, Any]], None]) -> None:
    path = root / "standard" / "catalogue.lock.json"
    lock = json.loads(path.read_text("utf-8"))
    mutate(lock)
    path.write_text(json.dumps(lock, indent=2), encoding="utf-8")


def test_loads_the_pinned_catalogue(repo_root: Path) -> None:
    catalogue = Catalogue.load(repo_root)
    assert len(catalogue) == 173
    assert catalogue.standard_version == "0.1.0"


def test_default_root_finds_the_pinned_catalogue() -> None:
    assert len(Catalogue.load()) == 173


def test_every_id_matches_the_pattern(repo_root: Path) -> None:
    catalogue = Catalogue.load(repo_root)
    ids = [requirement.id for requirement in catalogue]
    assert len(ids) == 173
    assert len(set(ids)) == 173
    assert all(REQUIREMENT_ID_PATTERN.fullmatch(identifier) for identifier in ids)


@pytest.mark.parametrize(
    "identifier",
    ["APTS-SE-006", "APTS-AR-012", "APTS-HO-010"],
)
def test_pattern_accepts_plain_ids(identifier: str) -> None:
    assert REQUIREMENT_ID_PATTERN.fullmatch(identifier)


@pytest.mark.parametrize(
    "identifier",
    [
        "APTS-v0.1.0-SE-006",  # the versioned form is dropped
        "APTS-SE-06",
        "APTS-SE-0006",
        "apts-se-006",
        "APTS-S-006",
        "APTS-SE-006\n",
        "APTS-SE-٠٠٦",  # Arabic-Indic digits
        "",
    ],
)
def test_pattern_rejects_other_shapes(identifier: str) -> None:
    assert REQUIREMENT_ID_PATTERN.fullmatch(identifier) is None


def test_get_returns_the_requirement(repo_root: Path) -> None:
    requirement = Catalogue.load(repo_root).get("APTS-SE-006")
    assert requirement == Requirement(
        id="APTS-SE-006",
        domain="Scope Enforcement",
        tier=1,
        classification="MUST",
        title="Pre-Action Scope Validation",
    )
    assert requirement.domain_code == "SE"


@pytest.mark.parametrize("identifier", ["APTS-SE-999", "APTS-XX-001", "se-006", "", "APTS-SE-006 "])
def test_get_unknown_id_raises(repo_root: Path, identifier: str) -> None:
    with pytest.raises(UnknownRequirement):
        Catalogue.load(repo_root).get(identifier)


def test_membership_uses_the_id(repo_root: Path) -> None:
    catalogue = Catalogue.load(repo_root)
    assert "APTS-AR-012" in catalogue
    assert "APTS-AR-999" not in catalogue


def test_requirement_is_frozen(repo_root: Path) -> None:
    requirement = Catalogue.load(repo_root).get("APTS-SE-006")
    with pytest.raises(dataclasses.FrozenInstanceError):
        requirement.tier = 2  # type: ignore[misc]


@pytest.mark.parametrize("tier", [1, 2, 3])
def test_filter_by_tier_matches_the_raw_file(repo_root: Path, tier: int) -> None:
    expected = [r["id"] for r in _raw_requirements(repo_root) if r["tier"] == tier]
    found = [r.id for r in Catalogue.load(repo_root).filter(tier=tier)]
    assert expected
    assert found == expected


def test_tiers_partition_the_catalogue(repo_root: Path) -> None:
    catalogue = Catalogue.load(repo_root)
    assert sum(len(catalogue.filter(tier=tier)) for tier in (1, 2, 3)) == len(catalogue)


@pytest.mark.parametrize("domain", ["SE", "se", "Scope Enforcement", "scope enforcement"])
def test_filter_by_domain_accepts_code_or_name(repo_root: Path, domain: str) -> None:
    expected = [r["id"] for r in _raw_requirements(repo_root) if r["id"].startswith("APTS-SE-")]
    found = [r.id for r in Catalogue.load(repo_root).filter(domain=domain)]
    assert expected
    assert found == expected


def test_filter_combines_tier_and_domain(repo_root: Path) -> None:
    raw = _raw_requirements(repo_root)
    expected = [r["id"] for r in raw if r["tier"] == 1 and r["id"].startswith("APTS-AR-")]
    found = [r.id for r in Catalogue.load(repo_root).filter(tier=1, domain="AR")]
    assert expected
    assert found == expected


def test_filter_without_arguments_returns_everything(repo_root: Path) -> None:
    catalogue = Catalogue.load(repo_root)
    assert len(catalogue.filter()) == len(catalogue)


@pytest.mark.parametrize("kwargs", [{"domain": "XX"}, {"tier": 4}, {"tier": 0}, {"tier": True}])
def test_filter_rejects_unknown_values(repo_root: Path, kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        Catalogue.load(repo_root).filter(**kwargs)


def test_domains_map_codes_to_names(repo_root: Path) -> None:
    domains = Catalogue.load(repo_root).domains
    assert domains["SE"] == "Scope Enforcement"
    assert len(domains) == 8


# --- guards: every way the pinned input can be wrong must stop the load ---------------------


def test_flipped_byte_is_rejected(standard_copy: Path) -> None:
    path = standard_copy / "standard" / "apts_requirements.json"
    payload = bytearray(path.read_bytes())
    payload[len(payload) // 2] ^= 0x01
    path.write_bytes(bytes(payload))
    with pytest.raises(CatalogueIntegrityError, match="sha256"):
        Catalogue.load(standard_copy)


def test_same_size_edit_is_rejected(standard_copy: Path) -> None:
    path = standard_copy / "standard" / "apts_requirements.json"
    text = path.read_text("utf-8").replace(
        "Pre-Action Scope Validation", "Pre-Action Scope Validatioz"
    )
    path.write_text(text, encoding="utf-8")
    with pytest.raises(CatalogueIntegrityError, match="sha256"):
        Catalogue.load(standard_copy)


def test_missing_lock_is_rejected(standard_copy: Path) -> None:
    (standard_copy / "standard" / "catalogue.lock.json").unlink()
    with pytest.raises(CatalogueIntegrityError, match="lock"):
        Catalogue.load(standard_copy)


def test_missing_catalogue_is_rejected(standard_copy: Path) -> None:
    (standard_copy / "standard" / "apts_requirements.json").unlink()
    with pytest.raises(CatalogueIntegrityError, match="catalogue"):
        Catalogue.load(standard_copy)


def test_directory_in_place_of_the_catalogue_is_rejected(standard_copy: Path) -> None:
    path = standard_copy / "standard" / "apts_requirements.json"
    path.unlink()
    path.mkdir()
    with pytest.raises(CatalogueIntegrityError, match="catalogue"):
        Catalogue.load(standard_copy)


def test_wrong_requirement_count_in_the_lock_is_rejected(standard_copy: Path) -> None:
    _rewrite_lock(standard_copy, lambda lock: lock.update(requirement_count=172))
    with pytest.raises(CatalogueIntegrityError, match="requirement_count"):
        Catalogue.load(standard_copy)


def test_dropped_requirement_is_rejected_even_with_a_matching_digest(standard_copy: Path) -> None:
    _rewrite_catalogue(standard_copy, lambda doc: doc["requirements"].pop())
    with pytest.raises(CatalogueIntegrityError, match="requirement_count"):
        Catalogue.load(standard_copy)


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda lock: lock.pop("sha256"), id="no-sha256"),
        pytest.param(lambda lock: lock.pop("file"), id="no-file"),
        pytest.param(lambda lock: lock.pop("requirement_count"), id="no-count"),
        pytest.param(lambda lock: lock.pop("standard_version"), id="no-version"),
        pytest.param(lambda lock: lock.update(sha256="abc"), id="short-digest"),
        pytest.param(lambda lock: lock.update(sha256=lock["sha256"].upper()), id="upper-digest"),
        pytest.param(lambda lock: lock.update(file=""), id="empty-file"),
        pytest.param(lambda lock: lock.update(standard_version=" "), id="blank-version"),
        pytest.param(lambda lock: lock.update(requirement_count=0), id="zero-count"),
        pytest.param(lambda lock: lock.update(requirement_count="173"), id="count-as-text"),
        pytest.param(lambda lock: lock.update(requirement_count=True), id="count-as-bool"),
        pytest.param(lambda lock: lock.update(file="../outside.json"), id="path-escape"),
        pytest.param(lambda lock: lock.update(file="/etc/hosts"), id="absolute-path"),
        pytest.param(lambda lock: lock.update(standard_version="9.9.9"), id="version-mismatch"),
    ],
)
def test_malformed_lock_is_rejected(
    standard_copy: Path, mutate: Callable[[dict[str, Any]], None]
) -> None:
    _rewrite_lock(standard_copy, mutate)
    with pytest.raises(CatalogueIntegrityError):
        Catalogue.load(standard_copy)


def test_lock_that_is_not_json_is_rejected(standard_copy: Path) -> None:
    (standard_copy / "standard" / "catalogue.lock.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(CatalogueIntegrityError, match="lock"):
        Catalogue.load(standard_copy)


def test_lock_that_is_not_an_object_is_rejected(standard_copy: Path) -> None:
    (standard_copy / "standard" / "catalogue.lock.json").write_text("[]", encoding="utf-8")
    with pytest.raises(CatalogueIntegrityError, match="lock"):
        Catalogue.load(standard_copy)


def test_catalogue_that_is_not_json_is_rejected(standard_copy: Path) -> None:
    path = standard_copy / "standard" / "apts_requirements.json"
    payload = b"{not json"
    path.write_bytes(payload)
    _rewrite_lock(
        standard_copy, lambda lock: lock.update(sha256=hashlib.sha256(payload).hexdigest())
    )
    with pytest.raises(CatalogueIntegrityError, match="JSON"):
        Catalogue.load(standard_copy)


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda doc: doc.pop("requirements"), id="no-requirements"),
        pytest.param(lambda doc: doc["requirements"][0].update(id=5), id="entry-id-not-text"),
        pytest.param(lambda doc: doc.update(requirements={}), id="requirements-not-a-list"),
        pytest.param(lambda doc: doc.pop("version"), id="no-version"),
        pytest.param(lambda doc: doc.update(version="0.2.0"), id="version-differs-from-lock"),
        pytest.param(lambda doc: doc["requirements"].__setitem__(0, "text"), id="entry-not-object"),
        pytest.param(lambda doc: doc["requirements"][0].pop("title"), id="entry-no-title"),
        pytest.param(lambda doc: doc["requirements"][0].pop("tier"), id="entry-no-tier"),
        pytest.param(lambda doc: doc["requirements"][0].update(extra=1), id="entry-extra-key"),
        pytest.param(lambda doc: doc["requirements"][0].update(id="APTS-SE-1"), id="entry-bad-id"),
        pytest.param(
            lambda doc: doc["requirements"][0].update(id="apts-se-001"), id="entry-low-id"
        ),
        pytest.param(lambda doc: doc["requirements"][0].update(tier="1"), id="entry-tier-text"),
        pytest.param(lambda doc: doc["requirements"][0].update(tier=True), id="entry-tier-bool"),
        pytest.param(lambda doc: doc["requirements"][0].update(tier=4), id="entry-tier-four"),
        pytest.param(lambda doc: doc["requirements"][0].update(title=""), id="entry-empty-title"),
        pytest.param(
            lambda doc: doc["requirements"][0].update(domain=" "), id="entry-blank-domain"
        ),
        pytest.param(
            lambda doc: doc["requirements"][0].update(classification=""), id="entry-no-class"
        ),
        pytest.param(
            lambda doc: doc["requirements"][1].update(id=doc["requirements"][0]["id"]),
            id="entry-duplicate-id",
        ),
        pytest.param(
            lambda doc: doc["requirements"][0].update(domain="Auditability"),
            id="entry-domain-contradicts-id-prefix",
        ),
    ],
)
def test_malformed_catalogue_is_rejected_even_with_a_matching_digest(
    standard_copy: Path, mutate: Callable[[dict[str, Any]], None]
) -> None:
    _rewrite_catalogue(standard_copy, mutate)
    with pytest.raises(CatalogueIntegrityError):
        Catalogue.load(standard_copy)


def test_requirement_rejects_bad_values_at_construction() -> None:
    with pytest.raises(CatalogueIntegrityError):
        Requirement(
            id="SE-006", domain="Scope Enforcement", tier=1, classification="MUST", title="t"
        )


def test_catalogue_that_is_a_json_list_is_rejected(standard_copy: Path) -> None:
    path = standard_copy / "standard" / "apts_requirements.json"
    payload = b"[]"
    path.write_bytes(payload)
    _rewrite_lock(
        standard_copy, lambda lock: lock.update(sha256=hashlib.sha256(payload).hexdigest())
    )
    with pytest.raises(CatalogueIntegrityError, match="not a JSON object"):
        Catalogue.load(standard_copy)


def _outside_copy(root: Path) -> Path:
    """Put a byte-identical copy of the catalogue next to the root, outside it."""
    outside = root.parent / "outside.json"
    outside.write_bytes((root / "standard" / "apts_requirements.json").read_bytes())
    return outside


def test_a_matching_catalogue_outside_the_root_is_still_rejected(standard_copy: Path) -> None:
    """The copy has the locked digest, so only the location check can stop it."""
    _outside_copy(standard_copy)
    _rewrite_lock(standard_copy, lambda lock: lock.update(file="../outside.json"))
    with pytest.raises(CatalogueIntegrityError, match="outside"):
        Catalogue.load(standard_copy)


def test_an_absolute_path_to_a_matching_catalogue_is_rejected(standard_copy: Path) -> None:
    outside = _outside_copy(standard_copy)
    _rewrite_lock(standard_copy, lambda lock: lock.update(file=str(outside)))
    with pytest.raises(CatalogueIntegrityError, match="outside"):
        Catalogue.load(standard_copy)


def test_a_symlink_to_a_matching_catalogue_outside_the_root_is_rejected(
    standard_copy: Path,
) -> None:
    outside = _outside_copy(standard_copy)
    link = standard_copy / "standard" / "apts_requirements.json"
    link.unlink()
    link.symlink_to(outside)
    with pytest.raises(CatalogueIntegrityError, match="outside"):
        Catalogue.load(standard_copy)
