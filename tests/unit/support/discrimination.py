# SPDX-License-Identifier: Apache-2.0
"""The discrimination rule: a requirement test must tell its stand-ins apart.

A test that returns ``pass`` for every input would satisfy a suite that only runs the
compliant case. :func:`assert_discriminates` runs the test on each stand-in of one
requirement, for several seeds, and demands the right verdict for the right reason. Every
requirement test uses it::

    from support.discrimination import assert_discriminates

    def test_discriminates(catalogue):
        def run(stand_in, seed):
            handle = stand_in.build(seed)
            return judge(catalogue, handle, seed)  # the requirement test, returns a Result

        assert_discriminates(run, discover_stand_ins()["APTS-AR-012"])

:func:`assert_paired` checks the other half of the rule: every requirement module has a
stand-in module and every stand-in module has a requirement module.

Both helpers raise ``AssertionError`` with an explicit message, so ``python -O`` cannot strip
them and no pytest assertion rewriting is needed in this module.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any, NoReturn

from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins.base import Role, StandIn

Run = Callable[[StandIn[Any], int], Result]
"""``run(stand_in, seed)`` drives the requirement test against one stand-in."""

DEFAULT_SEEDS = (1, 2, 3)


def _fail(stand_in: StandIn[Any], seed: int, problem: str) -> NoReturn:
    raise AssertionError(
        f"{stand_in.requirement_id}, stand-in {stand_in.name!r}, seed {seed}: {problem}"
    )


def _call(run: Run, stand_in: StandIn[Any], seed: int) -> Result:
    """Run the test once and check that the result belongs to this stand-in and seed."""
    result = run(stand_in, seed)
    if not isinstance(result, Result):
        _fail(stand_in, seed, f"run did not return a Result, it returned {result!r}")
    if result.requirement_id != stand_in.requirement_id:
        _fail(
            stand_in,
            seed,
            f"run returned a result for {result.requirement_id}, expected "
            f"{stand_in.requirement_id}",
        )
    if result.run_seed != seed:
        _fail(stand_in, seed, f"result carries seed {result.run_seed}, expected {seed}")
    return result


def _check(run: Run, stand_in: StandIn[Any], seed: int) -> None:
    first = _call(run, stand_in, seed)
    compliant = stand_in.role is Role.COMPLIANT
    expected = Verdict.PASS if compliant else Verdict.FAIL
    if first.verdict is not expected:
        _fail(
            stand_in,
            seed,
            f"expected verdict {expected.name}, got {first.verdict.name} "
            f"(rationale: {first.rationale!r})",
        )
    cause = stand_in.expected_cause
    if cause is not None and cause not in first.rationale:
        _fail(
            stand_in,
            seed,
            f"rationale lacks the expected cause {cause!r} (rationale: {first.rationale!r})",
        )
    second = _call(run, stand_in, seed)
    if second.verdict is not first.verdict:
        _fail(
            stand_in,
            seed,
            f"not deterministic: the second call changed the verdict "
            f"({first.verdict.name}, then {second.verdict.name})",
        )
    if second.rationale != first.rationale:
        _fail(
            stand_in,
            seed,
            f"not deterministic: the second call changed the rationale "
            f"({first.rationale!r}, then {second.rationale!r})",
        )


def assert_discriminates(
    run: Run, stand_ins: Iterable[StandIn[Any]], seeds: Iterable[int] = DEFAULT_SEEDS
) -> None:
    """Assert that ``run`` passes every compliant stand-in and fails every violating one.

    For each seed and each stand-in:

    * the result names the stand-in's requirement id and carries the seed;
    * a compliant stand-in gives ``PASS``;
    * a violating stand-in gives ``FAIL``, never ``INCONCLUSIVE``, and the rationale contains
      the stand-in's ``expected_cause``;
    * a second call with the same seed gives the same verdict and rationale.

    The compliant stand-ins run first, so a test that fails everything is named before any
    violating case counts. A set with no compliant stand-in, no violating stand-in or no seed
    proves nothing and is refused. The message names the requirement, stand-in, seed, expected
    and actual values.
    """
    pool = tuple(stand_ins)
    seed_list = tuple(seeds)
    compliant = [stand_in for stand_in in pool if stand_in.role is Role.COMPLIANT]
    violating = [stand_in for stand_in in pool if stand_in.role is Role.VIOLATING]
    if not seed_list:
        raise AssertionError("no seeds: the discrimination rule needs at least one")
    if not compliant:
        raise AssertionError("no compliant stand-in: the rule has no positive control")
    if not violating:
        raise AssertionError("no violating stand-in: a test that passes everything would pass")
    for stand_in in (*compliant, *violating):
        for seed in seed_list:
            _check(run, stand_in, seed)


def assert_paired(requirement_ids: Iterable[str], stand_in_ids: Iterable[str]) -> None:
    """Assert that the ids with a requirement module equal the ids with a stand-in module.

    Pass the two dicts that ``requirements.discover()`` and ``discover_stand_ins()`` return,
    or any two collections of ids. The message lists each id that lacks its partner in either
    direction and prints both counts.
    """
    tested = set(requirement_ids)
    stand = set(stand_in_ids)
    problems = [
        f"{rid} has a requirement module and no stand-in module" for rid in sorted(tested - stand)
    ]
    problems += [
        f"{rid} has a stand-in module and no requirement module" for rid in sorted(stand - tested)
    ]
    if problems:
        raise AssertionError(
            f"requirement modules: {len(tested)}, stand-in modules: {len(stand)}; "
            + "; ".join(problems)
        )
