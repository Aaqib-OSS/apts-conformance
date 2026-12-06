# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms and the discovery that registers them.

A stand-in module is named after its requirement id in lowercase, ``ar_012.py`` for
``APTS-AR-012``, and exposes one name:

``STAND_INS``
    A tuple of :class:`~apts_conformance.stand_ins.base.StandIn` objects, all for that id,
    with at least one compliant and at least one violating stand-in.

Dropping a module into this package registers it. No shared list changes, so two pull
requests that add two requirements never touch the same line. A module whose name starts
with an underscore (``_model.py``) is a helper that several stand-ins share, and discovery
skips it.

Discovery fails closed. :func:`discover_stand_ins` raises one :class:`StandInError` that names
the file when a module cannot be imported, lacks ``STAND_INS`` or holds something other than
a tuple of stand-ins, declares an id outside the catalogue or one that differs from its file
name, repeats a stand-in name, or lacks a compliant or a violating stand-in. ``base.py`` holds
:class:`~apts_conformance.stand_ins.base.StandIn` and ``test_model.py`` holds the model double
(APTS-SC-020); discovery skips both. Any other module name is an
error too, so a misspelled file cannot hide a stand-in from the pairing check.
"""

from __future__ import annotations

import importlib
import pkgutil
import re
from typing import Any

from apts_conformance.catalogue import Catalogue
from apts_conformance.stand_ins.base import Role, StandIn

DEFAULT_PACKAGE = "apts_conformance.stand_ins"
BASE_MODULE = "base"
HELPER_MODULES = frozenset({BASE_MODULE, "test_model"})

_MODULE_NAME = re.compile(r"[a-z]{2}_[0-9]{3}")

StandIns = tuple[StandIn[Any], ...]


class StandInError(Exception):
    """A stand-in module is missing, broken or misnamed. The pairing cannot be trusted."""


def _expected_id(module_name: str) -> str:
    domain, _, number = module_name.partition("_")
    return f"APTS-{domain.upper()}-{number}"


def _check_module(filename: str, module_name: str, module: Any, known: Catalogue) -> StandIns:
    """Return the stand-ins of one imported module, or raise :class:`StandInError`."""
    entries = getattr(module, "STAND_INS", None)
    if entries is None:
        raise StandInError(f"{filename}: STAND_INS is missing")
    if not isinstance(entries, tuple):
        raise StandInError(f"{filename}: STAND_INS must be a tuple of StandIn objects")
    expected = _expected_id(module_name)
    seen: set[str] = set()
    stand_ins: list[StandIn[Any]] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, StandIn):
            raise StandInError(f"{filename}: STAND_INS[{index}] is not a StandIn")
        stand_ins.append(entry)
        if entry.requirement_id not in known:
            raise StandInError(f"{filename}: {entry.requirement_id} is not in the catalogue")
        if entry.requirement_id != expected:
            raise StandInError(
                f"{filename}: {entry.name!r} declares {entry.requirement_id}, but the file "
                f"name stands for {expected}"
            )
        if entry.name in seen:
            raise StandInError(f"{filename}: duplicate stand-in name {entry.name!r}")
        seen.add(entry.name)
    roles = {entry.role for entry in stand_ins}
    for role in (Role.COMPLIANT, Role.VIOLATING):
        if role not in roles:
            raise StandInError(f"{filename}: no {role.value} stand-in for {expected}")
    return tuple(stand_ins)


def discover_stand_ins(
    package_name: str = DEFAULT_PACKAGE, catalogue: Catalogue | None = None
) -> dict[str, StandIns]:
    """Import every stand-in module of a package and return its stand-ins by id, in id order.

    Each value holds the stand-ins in the order the module declares them. ``catalogue`` defaults
    to the catalogue the checkout pins. Raises :class:`StandInError` on the first module that
    breaks a rule.
    """
    try:
        package = importlib.import_module(package_name)
    except Exception as error:
        raise StandInError(
            f"{package_name}: cannot import the package ({type(error).__name__})"
        ) from error
    search_path = getattr(package, "__path__", None)
    if search_path is None:
        raise StandInError(f"{package_name}: not a package")
    known = catalogue if catalogue is not None else Catalogue.load()

    found: dict[str, StandIns] = {}
    for info in sorted(pkgutil.iter_modules(search_path), key=lambda item: item.name):
        name = info.name
        filename = f"{name}.py"
        if not info.ispkg and (name in HELPER_MODULES or name.startswith("_")):
            continue
        if info.ispkg or not _MODULE_NAME.fullmatch(name):
            raise StandInError(
                f"{filename}: module name must be two lowercase letters, an underscore and "
                f"three digits (for example ar_012), or start with an underscore for a helper"
            )
        try:
            module = importlib.import_module(f"{package_name}.{name}")
        except Exception as error:
            raise StandInError(
                f"{filename}: cannot import ({type(error).__name__}: {error})"
            ) from error
        found[_expected_id(name)] = _check_module(filename, name, module, known)
    return dict(sorted(found.items()))
