#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Map each APTS requirement to its module, stand-ins and tests, and fail when the map drifts.

``docs/requirement-map.md`` is generated. Every ``path::symbol`` in it comes from the registries
(``requirements.discover()`` and ``stand_ins.discover_stand_ins()``) and from ``ast``, so no
citation is typed by hand and no test code runs.

Without a flag the script checks the tree and the committed map:

1. Every requirement module has ``tests/unit/requirements/test_<name>.py``, and that file holds
   a ``test_`` function.
2. Every ``test_<name>.py`` there has a requirement module (or a helper module it tests).
3. Every string shaped like a requirement id in ``tests/unit/requirements``,
   ``src/apts_conformance/requirements`` and ``src/apts_conformance/stand_ins`` is in the
   catalogue.
4. The modules found by listing each source directory are the modules the registry returns,
   and every requirement module has a stand-in module and the reverse.
5. The committed map exists, every ``path::symbol`` in it resolves (the file exists and
   defines the symbol), and the file equals the generated text byte for byte.

``--write`` regenerates the map. It refuses to write while a check of 1 to 4 fails, so the map
never records a broken tree. After a rebase, run ``python scripts/check_requirement_map.py
--write``: every pull request that touches a requirement module, a stand-in module or a
requirement test changes the map.

A module whose name starts with an underscore is a helper that the registries skip. The script
never decides on its own what a requirement module is: it takes the ids from the registries and
applies only that skip rule to the directory listing.

Exit status: 0 the map is current, 1 a violation, 2 the script could not run (usage error,
catalogue or registry failure, unexpected error). Status 2 is never a pass.
"""

from __future__ import annotations

import argparse
import ast
import importlib
import re
import sys
import traceback
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PREFIX = "check_requirement_map"
REQUIREMENTS_DIR = "src/apts_conformance/requirements"
STAND_INS_DIR = "src/apts_conformance/stand_ins"
TESTS_DIR = "tests/unit/requirements"
MAP_FILE = "docs/requirement-map.md"
WRITE_COMMAND = "python scripts/check_requirement_map.py --write"

# The symbols a requirement module is cited by. REQUIREMENT_ID and run are what discover()
# demands. evaluate is the entry point the pilot modules share, cited when a module defines it.
MODULE_SYMBOLS = ("REQUIREMENT_ID", "run")
OPTIONAL_MODULE_SYMBOLS = ("evaluate",)
STAND_IN_SYMBOL = "STAND_INS"

CITATION = re.compile(
    r"(?P<path>[A-Za-z0-9_./-]+\.py)::"
    r"(?P<symbol>[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)?)"
)


class CannotRun(Exception):
    """The script cannot reach a verdict. Its message says why."""


@dataclass(frozen=True)
class Toolkit:
    """What the project's own registries report."""

    standard_version: str
    catalogue: tuple[tuple[str, int, str], ...]
    requirements: tuple[str, ...]
    stand_ins: dict[str, tuple[tuple[str, str], ...]]
    stand_in_framework: frozenset[str]
    id_pattern: re.Pattern[str]


@dataclass(frozen=True)
class Entry:
    """One requirement that has a module, with everything the map cites for it."""

    requirement_id: str
    tier: int
    title: str
    module: str
    module_symbols: tuple[str, ...]
    stand_in_file: str
    stand_ins: tuple[tuple[str, str], ...]
    test_file: str
    tests: tuple[str, ...]


def stem_of(requirement_id: str) -> str:
    """Return the module name of a requirement id: ``APTS-AR-012`` gives ``ar_012``."""
    return requirement_id.removeprefix("APTS-").lower().replace("-", "_")


def load_toolkit(root: Path) -> Toolkit:
    """Import the registries of the project under ``root`` and read what they report."""
    src = (root / "src").resolve()
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(src))
    try:
        package = importlib.import_module("apts_conformance")
        location = Path(str(package.__file__)).resolve()
        if not location.is_relative_to(src):
            raise CannotRun(f"the toolkit imported from {location}, not from {src}")
        catalogue_module: Any = importlib.import_module("apts_conformance.catalogue")
        requirements_module: Any = importlib.import_module("apts_conformance.requirements")
        stand_ins_module: Any = importlib.import_module("apts_conformance.stand_ins")
    except CannotRun:
        raise
    except Exception as error:
        raise CannotRun(
            f"cannot import the toolkit from {src}: {type(error).__name__}: {error}"
        ) from error

    try:
        catalogue = catalogue_module.Catalogue.load(root)
    except Exception as error:
        raise CannotRun(f"catalogue: {type(error).__name__}: {error}") from error
    try:
        registered = requirements_module.discover(catalogue=catalogue)
    except Exception as error:
        raise CannotRun(f"requirement discovery: {type(error).__name__}: {error}") from error
    try:
        discovered = stand_ins_module.discover_stand_ins(catalogue=catalogue)
    except Exception as error:
        raise CannotRun(f"stand-in discovery: {type(error).__name__}: {error}") from error

    helpers = getattr(stand_ins_module, "HELPER_MODULES", None)
    framework = frozenset(name for name in helpers if isinstance(name, str)) if helpers else ()
    return Toolkit(
        standard_version=str(catalogue.standard_version),
        catalogue=tuple((r.id, int(r.tier), str(r.title)) for r in catalogue),
        requirements=tuple(sorted(registered)),
        stand_ins={
            requirement_id: tuple((str(entry.role), str(entry.name)) for entry in entries)
            for requirement_id, entries in sorted(discovered.items())
        },
        stand_in_framework=frozenset(framework),
        id_pattern=re.compile(f"{catalogue_module.REQUIREMENT_ID_PATTERN.pattern}[0-9]*"),
    )


class Sources:
    """Parse files under the root once. A file that does not parse is one problem."""

    def __init__(self, root: Path, problems: list[str]) -> None:
        self._root = root
        self._problems = problems
        self._trees: dict[str, ast.Module | None] = {}

    def tree(self, relative: str) -> ast.Module | None:
        if relative not in self._trees:
            try:
                text = (self._root / relative).read_text(encoding="utf-8")
                self._trees[relative] = ast.parse(text, filename=relative)
            except (OSError, UnicodeDecodeError, SyntaxError) as error:
                self._trees[relative] = None
                self._problems.append(f"{relative}: cannot parse: {type(error).__name__}: {error}")
        return self._trees[relative]


def _binds(node: ast.stmt, name: str) -> bool:
    if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
        return node.name == name
    if isinstance(node, ast.Assign):
        return any(isinstance(target, ast.Name) and target.id == name for target in node.targets)
    if isinstance(node, ast.AnnAssign):
        return isinstance(node.target, ast.Name) and node.target.id == name
    return False


def defines(tree: ast.Module, symbol: str) -> bool:
    """Return True when the module defines ``symbol`` or ``Class::method`` at its top level."""
    head, _, method = symbol.partition("::")
    for node in tree.body:
        if not method:
            if _binds(node, head):
                return True
        elif isinstance(node, ast.ClassDef) and node.name == head:
            if any(
                isinstance(member, ast.FunctionDef | ast.AsyncFunctionDef) and member.name == method
                for member in node.body
            ):
                return True
    return False


def collect_tests(tree: ast.Module) -> tuple[str, ...]:
    """List the test functions of a module: ``test_x`` and ``TestClass::test_x``, in file order."""
    names: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            if node.name.startswith("test_"):
                names.append(node.name)
        elif isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
            names.extend(
                f"{node.name}::{member.name}"
                for member in node.body
                if isinstance(member, ast.FunctionDef | ast.AsyncFunctionDef)
                and member.name.startswith("test_")
            )
    return tuple(dict.fromkeys(names))


def listed_modules(directory: Path, skip: Callable[[str], bool]) -> tuple[set[str], set[str]]:
    """Return (requirement-style module names, helper module names) found in a directory."""
    if not directory.is_dir():
        return set(), set()
    modules: set[str] = set()
    helpers: set[str] = set()
    for path in directory.glob("*.py"):
        if path.stem == "__init__":
            continue
        (helpers if skip(path.stem) else modules).add(path.stem)
    return modules, helpers


def check_structure(root: Path, kit: Toolkit, sources: Sources) -> tuple[list[str], list[Entry]]:
    """Run checks 1 to 4. Return the problems and the entries the map lists."""
    problems: list[str] = []
    known = {requirement_id: (tier, title) for requirement_id, tier, title in kit.catalogue}
    registered_stems = {
        stem_of(requirement_id): requirement_id for requirement_id in kit.requirements
    }

    if not kit.requirements:
        problems.append(
            f"no requirement module found under {REQUIREMENTS_DIR}: an empty map proves nothing"
        )

    # The directory listings against the registries.
    modules, helpers = listed_modules(root / REQUIREMENTS_DIR, lambda name: name.startswith("_"))
    unregistered = sorted(modules - set(registered_stems))
    if unregistered or len(modules) != len(kit.requirements):
        problems.append(
            f"{REQUIREMENTS_DIR}: the directory lists {len(modules)} requirement module(s) but "
            f"discover() returned {len(kit.requirements)}; "
            f"not registered: {', '.join(f'{name}.py' for name in unregistered) or 'none'}"
        )
    stand_modules, _ = listed_modules(
        root / STAND_INS_DIR,
        lambda name: name.startswith("_") or name in kit.stand_in_framework,
    )
    stand_stems = {stem_of(requirement_id): requirement_id for requirement_id in kit.stand_ins}
    stand_unregistered = sorted(stand_modules - set(stand_stems))
    if stand_unregistered or len(stand_modules) != len(kit.stand_ins):
        problems.append(
            f"{STAND_INS_DIR}: the directory lists {len(stand_modules)} stand-in module(s) but "
            f"discover_stand_ins() returned {len(kit.stand_ins)}; "
            f"not registered: {', '.join(f'{name}.py' for name in stand_unregistered) or 'none'}"
        )

    # Pairing of requirement modules and stand-in modules.
    for stem, requirement_id in sorted(registered_stems.items()):
        if requirement_id not in kit.stand_ins:
            problems.append(
                f"{requirement_id} has a requirement module {REQUIREMENTS_DIR}/{stem}.py "
                f"but no stand-in module {STAND_INS_DIR}/{stem}.py"
            )
    for stem, requirement_id in sorted(stand_stems.items()):
        if requirement_id not in registered_stems.values():
            problems.append(
                f"{STAND_INS_DIR}/{stem}.py has no requirement module {REQUIREMENTS_DIR}/{stem}.py"
            )

    # Test files, in both directions.
    entries: list[Entry] = []
    for stem, requirement_id in sorted(registered_stems.items()):
        module = f"{REQUIREMENTS_DIR}/{stem}.py"
        test_file = f"{TESTS_DIR}/test_{stem}.py"
        tests: tuple[str, ...] = ()
        if not (root / test_file).is_file():
            problems.append(f"{module} has no test file {test_file}")
        else:
            tree = sources.tree(test_file)
            if tree is not None:
                tests = collect_tests(tree)
                if not tests:
                    problems.append(f"{test_file} holds no test_ function")
        symbols = list(MODULE_SYMBOLS)
        module_tree = sources.tree(module)
        if module_tree is not None:
            symbols.extend(s for s in OPTIONAL_MODULE_SYMBOLS if defines(module_tree, s))
        tier, title = known[requirement_id]
        entries.append(
            Entry(
                requirement_id=requirement_id,
                tier=tier,
                title=" ".join(title.split()),
                module=module,
                module_symbols=tuple(symbols),
                stand_in_file=f"{STAND_INS_DIR}/{stem}.py",
                stand_ins=kit.stand_ins.get(requirement_id, ()),
                test_file=test_file,
                tests=tests,
            )
        )
    tests_dir = root / TESTS_DIR
    if tests_dir.is_dir():
        for path in sorted(tests_dir.glob("test_*.py")):
            stem = path.stem.removeprefix("test_")
            tests_a_helper = stem in helpers or f"_{stem}" in helpers
            if stem not in registered_stems and not tests_a_helper:
                problems.append(
                    f"{TESTS_DIR}/{path.name} has no requirement module "
                    f"{REQUIREMENTS_DIR}/{stem}.py"
                )

    # Requirement ids in the three directories.
    for directory in (REQUIREMENTS_DIR, STAND_INS_DIR, TESTS_DIR):
        base = root / directory
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.py")):
            relative = path.relative_to(root).as_posix()
            text = path.read_text(encoding="utf-8", errors="replace")
            for number, line in enumerate(text.splitlines(), start=1):
                for match in kit.id_pattern.finditer(line):
                    if match.group(0) not in known:
                        problems.append(
                            f"{relative}:{number}: {match.group(0)} is not in the catalogue"
                        )
    return problems, entries


def render(kit: Toolkit, entries: Sequence[Entry]) -> str:
    """Return the text of the map."""
    total = len(kit.catalogue)
    tiers = sorted({tier for _, tier, _ in kit.catalogue})
    lines = [
        "# Requirement map",
        "",
        "This file maps each APTS requirement that has a requirement module to that module, "
        "its stand-ins and its tests. "
        f"`{WRITE_COMMAND}` generates it, and `python scripts/check_requirement_map.py` checks "
        "it. A hand edit fails the check, because the check compares the committed file with "
        "the generated text byte for byte.",
        "",
        "Each `path::symbol` below is a citation. The check reads the cited file with `ast` and "
        "requires that the file defines the symbol, so a renamed function fails the check until "
        "you regenerate the map.",
        "",
        "Cost: a pull request that adds or changes a requirement module, a stand-in module or a "
        "requirement test changes this file. After a rebase, run "
        f"`{WRITE_COMMAND}` and commit the result. Never resolve a conflict in this file by hand.",
        "",
        f"APTS standard version {kit.standard_version}. "
        f"{len(entries)} of {total} catalogue requirements have a module.",
        "",
        "| Tier | With a module | In the catalogue |",
        "| --- | --- | --- |",
    ]
    for tier in tiers:
        in_catalogue = sum(1 for _, t, _ in kit.catalogue if t == tier)
        covered = sum(1 for entry in entries if entry.tier == tier)
        lines.append(f"| {tier} | {covered} | {in_catalogue} |")
    for entry in entries:
        lines += ["", f"## {entry.requirement_id}", "", f"- Title: {entry.title}"]
        lines.append(f"- Tier: {entry.tier}")
        cited = ", ".join(f"`{entry.module}::{symbol}`" for symbol in entry.module_symbols)
        lines.append(f"- Module: {cited}")
        lines.append(f"- Stand-ins: `{entry.stand_in_file}::{STAND_IN_SYMBOL}`")
        for role in ("compliant", "violating"):
            names = ", ".join(f"`{name}`" for r, name in entry.stand_ins if r == role)
            if names:
                lines.append(f"  - {role}: {names}")
        lines.append(f"- Tests ({len(entry.tests)}):")
        lines += [f"  - `{entry.test_file}::{name}`" for name in entry.tests]
    return "\n".join(lines) + "\n"


def check_citations(root: Path, text: str, label: str, sources: Sources) -> list[str]:
    """Resolve every ``path::symbol`` in ``text``: the file exists and defines the symbol."""
    problems: list[str] = []
    missing: dict[str, list[int]] = {}
    for number, line in enumerate(text.split("\n"), start=1):
        for match in CITATION.finditer(line):
            path_text, symbol = match.group("path"), match.group("symbol")
            target = (root / path_text).resolve()
            if not target.is_relative_to(root):
                problems.append(
                    f"{label}:{number}: {path_text}::{symbol}: the path leaves the repository"
                )
            elif not target.is_file():
                missing.setdefault(path_text, []).append(number)
            else:
                tree = sources.tree(target.relative_to(root).as_posix())
                if tree is not None and not defines(tree, symbol):
                    problems.append(f"{label}:{number}: {path_text} does not define {symbol}")
    for path_text, numbers in missing.items():
        problems.append(
            f"{label}:{numbers[0]}: {path_text} does not exist (cited {len(numbers)} time(s))"
        )
    return problems


def first_difference(committed: bytes, generated: bytes) -> tuple[int, str, str]:
    """Return the 1-based number of the first differing line and both versions of it."""
    left = committed.decode("utf-8", errors="replace").split("\n")
    right = generated.decode("utf-8", errors="replace").split("\n")
    for index in range(max(len(left), len(right))):
        old = left[index] if index < len(left) else "<end of file>"
        new = right[index] if index < len(right) else "<end of file>"
        if old != new:
            return index + 1, old, new
    return 0, "", ""


def summary(kit: Toolkit, entries: Sequence[Entry]) -> list[str]:
    total = len(kit.catalogue)
    lines = [f"{len(entries)} of {total} catalogue requirements have a module"]
    for tier in sorted({tier for _, tier, _ in kit.catalogue}):
        in_catalogue = sum(1 for _, t, _ in kit.catalogue if t == tier)
        covered = sum(1 for entry in entries if entry.tier == tier)
        lines.append(f"  tier {tier}: {covered} of {in_catalogue}")
    return lines


def report(problems: Iterable[str]) -> int:
    count = 0
    for problem in problems:
        print(f"{PREFIX}: {problem}", file=sys.stderr)
        count += 1
    print(f"{PREFIX}: FAIL, {count} problem(s)", file=sys.stderr)
    return 1


def check(root: Path, write: bool) -> int:
    if not root.is_dir():
        raise CannotRun(f"--root {root} is not a directory")
    kit = load_toolkit(root)
    problems: list[str] = []
    sources = Sources(root, problems)
    structure, entries = check_structure(root, kit, sources)
    problems += structure
    map_path = root / MAP_FILE

    if write:
        if problems:
            return report(problems)
        text = render(kit, entries)
        problems += check_citations(root, text, "generated map", sources)
        if problems:
            return report(problems)
        map_path.parent.mkdir(parents=True, exist_ok=True)
        map_path.write_bytes(text.encode("utf-8"))
        print(f"{PREFIX}: wrote {MAP_FILE}, {summary(kit, entries)[0]}")
        return 0

    if not map_path.is_file():
        problems.append(f"{MAP_FILE} does not exist; generate it with: {WRITE_COMMAND}")
    else:
        committed = map_path.read_bytes()
        problems += check_citations(
            root, committed.decode("utf-8", errors="replace"), MAP_FILE, sources
        )
        if not structure:
            generated = render(kit, entries).encode("utf-8")
            if committed != generated:
                number, old, new = first_difference(committed, generated)
                problems.append(
                    f"{MAP_FILE} differs from the generated text at line {number}\n"
                    f"    committed: {old[:160]}\n"
                    f"    generated: {new[:160]}\n"
                    f"    regenerate it with: {WRITE_COMMAND}"
                )
    if problems:
        return report(problems)
    lines = summary(kit, entries)
    print(f"{PREFIX}: OK, {lines[0]}")
    for line in lines[1:]:
        print(f"{PREFIX}:{line}")
    print(
        f"{PREFIX}: {len(entries)} requirement module(s), {len(kit.stand_ins)} stand-in "
        f"module(s), {sum(len(entry.tests) for entry in entries)} test function(s) mapped"
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="check_requirement_map.py",
        description="Check docs/requirement-map.md against the registries, or regenerate it.",
    )
    parser.add_argument("--write", action="store_true", help="regenerate the map")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="repository root (default: the parent of scripts/)",
    )
    args = parser.parse_args(argv)
    try:
        return check(args.root.resolve(), args.write)
    except CannotRun as error:
        print(f"{PREFIX}: cannot run: {error}", file=sys.stderr)
        return 2
    except Exception:
        traceback.print_exc()
        print(f"{PREFIX}: cannot run: unexpected error", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
