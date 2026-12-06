# SPDX-License-Identifier: Apache-2.0
"""Command line interface: ``apts-conformance``.

Commands
--------
``version``
    Print the toolkit version and the APTS standard version of the verified catalogue.
``list [--tier N] [--domain D]``
    Print one tab-separated line per requirement: id, tier, classification, domain, title.
``verify-catalogue``
    Check the pinned catalogue against its lock and report the result.
``run``
    Run every registered requirement test and print one line per result. With no test
    registered, nothing was measured, and the command says so and exits with 3.

Every command takes ``--root DIR``, the directory that holds ``standard/``. It defaults to
the checkout the package runs from.

Exit codes
----------
``0``
    Every result is ``PASS`` or ``NOT_APPLICABLE``.
``1``
    At least one result is ``FAIL``.
``2``
    Nothing failed, but at least one result is ``INCONCLUSIVE``.
``3``
    Nothing was measured. An empty run is never a pass.
``4``
    The catalogue failed its integrity check, so no command trusted its input.
``64``
    Usage error, such as an unknown option or tier.

The numbers 0 to 3 are the verdict codes of :func:`apts_conformance.result.exit_code`. Usage
errors use 64 so that a mistyped option cannot read as an inconclusive run.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from pathlib import Path
from typing import NoReturn

from apts_conformance import __version__
from apts_conformance.catalogue import Catalogue, CatalogueIntegrityError
from apts_conformance.result import Result, exit_code

EXIT_CATALOGUE_INVALID = 4
EXIT_USAGE = 64

RequirementTest = Callable[[Catalogue], Result]
"""A requirement test takes the verified catalogue and returns the result for one requirement."""

REQUIREMENT_TESTS: dict[str, RequirementTest] = {}
"""Registered requirement tests, keyed by requirement id. ``run`` calls them in id order."""

_EPILOG = """\
exit codes:
  0   every result is pass or not_applicable
  1   at least one result is fail
  2   nothing failed, but at least one result is inconclusive
  3   nothing was measured (an empty run is never a pass)
  4   the catalogue failed its integrity check
  64  usage error
"""


class _Parser(argparse.ArgumentParser):
    """An argument parser whose usage errors exit with 64, apart from the verdict codes."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {message}\n")


def _build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="apts-conformance",
        description="Executable conformance tests for the OWASP APTS standard.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    common = _Parser(add_help=False)
    common.add_argument(
        "--root", type=Path, default=None, help="directory that holds standard/ (default: checkout)"
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="command")
    commands.add_parser("version", parents=[common], help="print the toolkit and standard versions")
    listing = commands.add_parser("list", parents=[common], help="list the catalogue requirements")
    listing.add_argument("--tier", type=int, choices=(1, 2, 3), help="only this tier")
    listing.add_argument("--domain", help="only this domain, by code (SE) or name")
    commands.add_parser(
        "verify-catalogue", parents=[common], help="check the pinned catalogue against its lock"
    )
    commands.add_parser("run", parents=[common], help="run the registered requirement tests")
    return parser


def _exit_status(request: SystemExit) -> int:
    code = request.code
    if code is None:
        return 0
    return code if isinstance(code, int) else EXIT_USAGE


def _version(_args: argparse.Namespace, catalogue: Catalogue) -> int:
    print(f"APTS standard {catalogue.standard_version} (catalogue sha256 {catalogue.sha256})")
    return 0


def _list(args: argparse.Namespace, catalogue: Catalogue) -> int:
    try:
        rows = catalogue.filter(tier=args.tier, domain=args.domain)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE
    for requirement in rows:
        fields = (
            requirement.id,
            str(requirement.tier),
            requirement.classification,
            requirement.domain,
            requirement.title,
        )
        print("\t".join(fields))
    return 0


def _verify_catalogue(_args: argparse.Namespace, catalogue: Catalogue) -> int:
    print(
        f"catalogue OK: {len(catalogue)} requirements, "
        f"APTS standard {catalogue.standard_version}, sha256 {catalogue.sha256}"
    )
    return 0


def _run(_args: argparse.Namespace, catalogue: Catalogue) -> int:
    results: list[Result] = []
    for requirement_id in sorted(REQUIREMENT_TESTS):
        result = REQUIREMENT_TESTS[requirement_id](catalogue)
        if result.requirement_id != requirement_id:
            raise ValueError(
                f"the test registered for {requirement_id} returned a result for "
                f"{result.requirement_id}"
            )
        results.append(result)
        rationale = " ".join(result.rationale.split())
        print(f"{result.requirement_id}\t{result.verdict.value}\t{rationale}")
    if not results:
        print("nothing was measured: no requirement tests are registered", file=sys.stderr)
    return exit_code(results)


_HANDLERS: dict[str, Callable[[argparse.Namespace, Catalogue], int]] = {
    "version": _version,
    "list": _list,
    "verify-catalogue": _verify_catalogue,
    "run": _run,
}


def main(argv: list[str] | None = None) -> int:
    """Run the command line interface and return the process exit code."""
    try:
        args = _build_parser().parse_args(argv)
    except SystemExit as request:
        return _exit_status(request)
    if args.command == "version":
        print(f"apts-conformance {__version__}")
    try:
        catalogue = Catalogue.load(args.root)
    except CatalogueIntegrityError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_CATALOGUE_INVALID
    return _HANDLERS[args.command](args, catalogue)
