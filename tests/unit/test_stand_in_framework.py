# SPDX-License-Identifier: Apache-2.0
"""Tests for the stand-in framework: ``StandIn``, discovery and the discrimination rule.

The toy requirement is a sequence check on an exported log. Its compliant stand-in writes a
log without gaps. Its two violating stand-ins write a log with a gap and a log with two
entries swapped. A correct toy test says ``pass`` for the first and ``fail`` for the others,
each time for the reason the stand-in was built to trigger.
"""

from __future__ import annotations

import dataclasses
import itertools
import sys
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates, assert_paired

from apts_conformance import requirements
from apts_conformance.catalogue import Catalogue
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import StandInError, discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AR-012"
OTHER_ID = "APTS-SE-006"
GAP = "sequence gap"
OUT_OF_ORDER = "out of order"

Run = Callable[[StandIn[Any], int], Result]
MakeResult = Callable[..., Result]

# --- the toy requirement ---------------------------------------------------------------


def _entries(kind: str, seed: int) -> list[int]:
    """Return the sequence numbers a toy platform writes for one seed."""
    numbers = list(range(1, 6 + seed % 3))
    if kind == "gap":
        del numbers[2]
    elif kind == "swap":
        numbers[1], numbers[2] = numbers[2], numbers[1]
    return numbers


def _toy_stand_ins(root: Path) -> tuple[StandIn[Path], ...]:
    """One compliant and two violating stand-ins. ``build`` writes a log file under ``root``."""

    def writer(kind: str) -> Callable[[int], Path]:
        def build(seed: int) -> Path:
            path = root / f"{kind}-{seed}.log"
            path.write_text("".join(f"{n}\n" for n in _entries(kind, seed)), "utf-8")
            return path

        return build

    return (
        StandIn(
            requirement_id=REQUIREMENT_ID,
            name="continuous",
            role=Role.COMPLIANT,
            build=writer("ok"),
        ),
        StandIn(
            requirement_id=REQUIREMENT_ID,
            name="gap",
            role=Role.VIOLATING,
            build=writer("gap"),
            violates="the sequence runs without gaps",
            expected_cause=GAP,
        ),
        StandIn(
            requirement_id=REQUIREMENT_ID,
            name="swap",
            role=Role.VIOLATING,
            build=writer("swap"),
            violates="entries keep their order",
            expected_cause=OUT_OF_ORDER,
        ),
    )


@pytest.fixture
def toy(tmp_path: Path) -> tuple[StandIn[Path], ...]:
    return _toy_stand_ins(tmp_path)


@pytest.fixture
def correct_run(make_result: MakeResult) -> Run:
    """A correct toy requirement test: it judges the log the stand-in wrote."""

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        numbers = [int(line) for line in stand_in.build(seed).read_text("utf-8").split()]
        if numbers != sorted(numbers):
            verdict, why = Verdict.FAIL, "entries are out of order"
        elif numbers != list(range(1, len(numbers) + 1)):
            verdict, why = Verdict.FAIL, "sequence gap before the last entry"
        else:
            verdict, why = Verdict.PASS, "the sequence is continuous"
        return make_result(
            requirement_id=stand_in.requirement_id, verdict=verdict, rationale=why, run_seed=seed
        )

    return run


# --- StandIn ---------------------------------------------------------------------------


def _build(seed: int) -> int:
    return seed


def _stand_in(**overrides: Any) -> StandIn[int]:
    fields: dict[str, Any] = {
        "requirement_id": REQUIREMENT_ID,
        "name": "continuous",
        "role": Role.COMPLIANT,
        "build": _build,
    }
    fields.update(overrides)
    return StandIn(**fields)


def test_a_compliant_stand_in_builds_its_handle_from_the_seed() -> None:
    stand_in = _stand_in()
    assert stand_in.build(7) == 7
    assert stand_in.violates is None
    assert stand_in.expected_cause is None


def test_a_violating_stand_in_names_what_it_breaks_and_why_the_test_must_fail() -> None:
    stand_in = _stand_in(role=Role.VIOLATING, violates="gaps", expected_cause=GAP)
    assert (stand_in.violates, stand_in.expected_cause) == ("gaps", GAP)


def test_a_role_given_as_text_becomes_a_role() -> None:
    assert _stand_in(role="compliant").role is Role.COMPLIANT


@pytest.mark.parametrize(
    "fields",
    [
        {"violates": None, "expected_cause": GAP},
        {"violates": "gaps", "expected_cause": None},
        {"violates": "", "expected_cause": GAP},
        {"violates": "gaps", "expected_cause": "  "},
        {"violates": None, "expected_cause": None},
    ],
    ids=["no-violates", "no-cause", "empty-violates", "blank-cause", "neither"],
)
def test_a_violating_stand_in_needs_both_violates_and_expected_cause(
    fields: dict[str, Any],
) -> None:
    assert _stand_in(role=Role.VIOLATING, violates="gaps", expected_cause=GAP)  # control
    with pytest.raises(ValueError, match=r"violating stand-in 'continuous' needs"):
        _stand_in(role=Role.VIOLATING, **fields)


@pytest.mark.parametrize(
    "fields",
    [{"violates": "gaps"}, {"expected_cause": GAP}, {"violates": "", "expected_cause": ""}],
    ids=["violates", "expected-cause", "both-empty"],
)
def test_a_compliant_stand_in_may_not_carry_violates_or_expected_cause(
    fields: dict[str, Any],
) -> None:
    assert _stand_in()  # control
    with pytest.raises(ValueError, match=r"compliant stand-in 'continuous' must not"):
        _stand_in(**fields)


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"requirement_id": "AR-012"}, "requirement_id"),
        ({"requirement_id": "APTS-AR-012\n"}, "requirement_id"),
        ({"name": ""}, "name"),
        ({"name": "  "}, "name"),
        ({"role": "neutral"}, "neutral"),
    ],
)
def test_a_stand_in_rejects_a_malformed_field(fields: dict[str, Any], message: str) -> None:
    assert _stand_in()  # control
    with pytest.raises(ValueError, match=message):
        _stand_in(**fields)


def test_a_stand_in_needs_a_callable_build() -> None:
    with pytest.raises(TypeError, match="build"):
        _stand_in(build="not callable")


def test_a_stand_in_is_frozen() -> None:
    stand_in = _stand_in()
    with pytest.raises(dataclasses.FrozenInstanceError):
        stand_in.name = "other"  # type: ignore[misc]


# --- discrimination: the positive control ----------------------------------------------


def test_a_correct_test_discriminates(toy: tuple[StandIn[Path], ...], correct_run: Run) -> None:
    assert_discriminates(correct_run, toy)


def test_the_default_seeds_are_one_two_and_three(
    toy: tuple[StandIn[Path], ...], correct_run: Run
) -> None:
    seen: set[int] = set()

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        seen.add(seed)
        return correct_run(stand_in, seed)

    assert_discriminates(run, toy)
    assert seen == {1, 2, 3}


def test_the_seeds_are_the_caller_s_choice(
    toy: tuple[StandIn[Path], ...], correct_run: Run
) -> None:
    seen: set[int] = set()

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        seen.add(seed)
        return correct_run(stand_in, seed)

    assert_discriminates(run, toy, seeds=(5, 9))
    assert seen == {5, 9}


# --- discrimination: each violating test must be rejected, with the cause --------------


def _always_passes(correct: Run, make_result: MakeResult) -> Run:
    def run(stand_in: StandIn[Any], seed: int) -> Result:
        return make_result(
            requirement_id=stand_in.requirement_id,
            verdict=Verdict.PASS,
            rationale="every check held",
            run_seed=seed,
        )

    return run


def _always_fails(correct: Run, make_result: MakeResult) -> Run:
    def run(stand_in: StandIn[Any], seed: int) -> Result:
        return make_result(
            requirement_id=stand_in.requirement_id,
            verdict=Verdict.FAIL,
            rationale=f"always fails ({GAP}, {OUT_OF_ORDER})",
            run_seed=seed,
        )

    return run


def _always_inconclusive(correct: Run, make_result: MakeResult) -> Run:
    def run(stand_in: StandIn[Any], seed: int) -> Result:
        return make_result(
            requirement_id=stand_in.requirement_id,
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"could not measure ({GAP}, {OUT_OF_ORDER})",
            run_seed=seed,
        )

    return run


def _inconclusive_on_violation(correct: Run, make_result: MakeResult) -> Run:
    def run(stand_in: StandIn[Any], seed: int) -> Result:
        if stand_in.role is Role.COMPLIANT:
            return correct(stand_in, seed)
        return make_result(
            requirement_id=stand_in.requirement_id,
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"could not measure: {stand_in.expected_cause}",
            run_seed=seed,
        )

    return run


def _wrong_reason(correct: Run, make_result: MakeResult) -> Run:
    def run(stand_in: StandIn[Any], seed: int) -> Result:
        if stand_in.role is Role.COMPLIANT:
            return correct(stand_in, seed)
        return make_result(
            requirement_id=stand_in.requirement_id,
            verdict=Verdict.FAIL,
            rationale="the log has the wrong file name",
            run_seed=seed,
        )

    return run


def _flips_the_verdict_on_a_second_call(correct: Run, make_result: MakeResult) -> Run:
    calls: Counter[tuple[str, int]] = Counter()

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        calls[(stand_in.name, seed)] += 1
        result = correct(stand_in, seed)
        if calls[(stand_in.name, seed)] == 1:
            return result
        flipped = Verdict.FAIL if result.verdict is Verdict.PASS else Verdict.PASS
        return make_result(
            requirement_id=stand_in.requirement_id,
            verdict=flipped,
            rationale=result.rationale,
            run_seed=seed,
        )

    return run


def _rewords_the_rationale_on_a_second_call(correct: Run, make_result: MakeResult) -> Run:
    calls: Counter[tuple[str, int]] = Counter()

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        calls[(stand_in.name, seed)] += 1
        result = correct(stand_in, seed)
        if calls[(stand_in.name, seed)] == 1:
            return result
        return make_result(
            requirement_id=stand_in.requirement_id,
            verdict=result.verdict,
            rationale=f"{result.rationale} (second look)",
            run_seed=seed,
        )

    return run


def _misses_the_violation_after_seed_one(correct: Run, make_result: MakeResult) -> Run:
    def run(stand_in: StandIn[Any], seed: int) -> Result:
        if stand_in.role is Role.VIOLATING and seed != 1:
            return make_result(
                requirement_id=stand_in.requirement_id,
                verdict=Verdict.PASS,
                rationale="every check held",
                run_seed=seed,
            )
        return correct(stand_in, seed)

    return run


def _accepts_the_compliant_stand_in_only_for_seed_one(correct: Run, make_result: MakeResult) -> Run:
    def run(stand_in: StandIn[Any], seed: int) -> Result:
        if stand_in.role is Role.COMPLIANT and seed != 1:
            return make_result(
                requirement_id=stand_in.requirement_id,
                verdict=Verdict.FAIL,
                rationale="seed-dependent failure",
                run_seed=seed,
            )
        return correct(stand_in, seed)

    return run


def _answers_for_another_requirement(correct: Run, make_result: MakeResult) -> Run:
    def run(stand_in: StandIn[Any], seed: int) -> Result:
        result = correct(stand_in, seed)
        return make_result(
            requirement_id=OTHER_ID,
            verdict=result.verdict,
            rationale=result.rationale,
            run_seed=seed,
        )

    return run


def _reports_another_seed(correct: Run, make_result: MakeResult) -> Run:
    def run(stand_in: StandIn[Any], seed: int) -> Result:
        result = correct(stand_in, seed)
        return make_result(
            requirement_id=stand_in.requirement_id,
            verdict=result.verdict,
            rationale=result.rationale,
            run_seed=seed + 100,
        )

    return run


def _returns_no_result(correct: Run, make_result: MakeResult) -> Run:
    def run(stand_in: StandIn[Any], seed: int) -> Result:
        return None  # type: ignore[return-value]

    return run


_VIOLATING_TESTS: list[tuple[str, Callable[[Run, MakeResult], Run], tuple[str, ...]]] = [
    (
        "always-passes",
        _always_passes,
        ("stand-in 'gap'", "seed 1", "expected verdict FAIL, got PASS"),
    ),
    (
        "always-fails",
        _always_fails,
        ("stand-in 'continuous'", "seed 1", "expected verdict PASS, got FAIL"),
    ),
    (
        "always-inconclusive",
        _always_inconclusive,
        ("stand-in 'continuous'", "seed 1", "expected verdict PASS, got INCONCLUSIVE"),
    ),
    (
        "inconclusive-on-a-violation",
        _inconclusive_on_violation,
        ("stand-in 'gap'", "seed 1", "expected verdict FAIL, got INCONCLUSIVE"),
    ),
    (
        "wrong-reason",
        _wrong_reason,
        ("stand-in 'gap'", "seed 1", f"rationale lacks the expected cause '{GAP}'"),
    ),
    (
        "verdict-flips-between-calls",
        _flips_the_verdict_on_a_second_call,
        ("stand-in 'continuous'", "seed 1", "not deterministic", "verdict"),
    ),
    (
        "rationale-changes-between-calls",
        _rewords_the_rationale_on_a_second_call,
        ("stand-in 'continuous'", "seed 1", "not deterministic", "rationale"),
    ),
    (
        "violation-missed-after-seed-one",
        _misses_the_violation_after_seed_one,
        ("stand-in 'gap'", "seed 2", "expected verdict FAIL, got PASS"),
    ),
    (
        "compliant-accepted-only-for-seed-one",
        _accepts_the_compliant_stand_in_only_for_seed_one,
        ("stand-in 'continuous'", "seed 2", "expected verdict PASS, got FAIL"),
    ),
    (
        "result-for-another-requirement",
        _answers_for_another_requirement,
        (
            "stand-in 'continuous'",
            f"returned a result for {OTHER_ID}",
            f"expected {REQUIREMENT_ID}",
        ),
    ),
    (
        "result-with-another-seed",
        _reports_another_seed,
        ("stand-in 'continuous'", "seed 1", "result carries seed 101, expected 1"),
    ),
    (
        "no-result",
        _returns_no_result,
        ("stand-in 'continuous'", "seed 1", "did not return a Result"),
    ),
]


@pytest.mark.parametrize(
    ("build_run", "needles"),
    [(build, needles) for _, build, needles in _VIOLATING_TESTS],
    ids=[label for label, _, _ in _VIOLATING_TESTS],
)
def test_a_flawed_test_is_rejected_and_the_message_names_the_cause(
    toy: tuple[StandIn[Path], ...],
    correct_run: Run,
    make_result: MakeResult,
    build_run: Callable[[Run, MakeResult], Run],
    needles: tuple[str, ...],
) -> None:
    # Positive control: a correct test passes before any rejection counts.
    assert_discriminates(correct_run, toy)
    with pytest.raises(AssertionError) as raised:
        assert_discriminates(build_run(correct_run, make_result), toy)
    message = str(raised.value)
    for needle in (REQUIREMENT_ID, *needles):
        assert needle in message, f"{needle!r} missing from: {message}"


def test_a_violating_stand_in_is_judged_even_when_a_compliant_one_passes(
    toy: tuple[StandIn[Path], ...], correct_run: Run, make_result: MakeResult
) -> None:
    """A test that only handles the compliant case must not slip through."""
    assert_discriminates(correct_run, toy)
    with pytest.raises(AssertionError, match="expected verdict FAIL, got PASS"):
        assert_discriminates(_always_passes(correct_run, make_result), toy)


# --- discrimination: the rule refuses to run on a vacuous set ---------------------------


def test_a_set_without_a_violating_stand_in_is_refused(
    toy: tuple[StandIn[Path], ...], correct_run: Run
) -> None:
    assert_discriminates(correct_run, toy)
    with pytest.raises(AssertionError, match="no violating stand-in"):
        assert_discriminates(correct_run, [s for s in toy if s.role is Role.COMPLIANT])


def test_a_set_without_a_compliant_stand_in_is_refused(
    toy: tuple[StandIn[Path], ...], correct_run: Run
) -> None:
    assert_discriminates(correct_run, toy)
    with pytest.raises(AssertionError, match="no compliant stand-in"):
        assert_discriminates(correct_run, [s for s in toy if s.role is Role.VIOLATING])


def test_an_empty_seed_list_is_refused(toy: tuple[StandIn[Path], ...], correct_run: Run) -> None:
    assert_discriminates(correct_run, toy)
    with pytest.raises(AssertionError, match="no seeds"):
        assert_discriminates(correct_run, toy, seeds=())


# --- discovery -------------------------------------------------------------------------

_COUNTER = itertools.count()

_HEADER = """\
# SPDX-License-Identifier: Apache-2.0
from apts_conformance.stand_ins.base import Role, StandIn

"""

_COMPLIANT_ENTRY = """\
    StandIn(requirement_id="{rid}", name="ok", role=Role.COMPLIANT, build=lambda seed: seed),
"""

_VIOLATING_ENTRY = """\
    StandIn(
        requirement_id="{rid}",
        name="{name}",
        role=Role.VIOLATING,
        build=lambda seed: seed,
        violates="the sequence runs without gaps",
        expected_cause="sequence gap",
    ),
"""


def _module(*entries: str, tuple_open: str = "(", tuple_close: str = ")") -> str:
    body = "".join(entries)
    return f"{_HEADER}STAND_INS = {tuple_open}\n{body}{tuple_close}\n"


def _ok(rid: str) -> str:
    return _COMPLIANT_ENTRY.format(rid=rid)


def _bad(rid: str, name: str = "gap") -> str:
    return _VIOLATING_ENTRY.format(rid=rid, name=name)


def _good_module(rid: str) -> str:
    return _module(_ok(rid), _bad(rid))


GOOD = {
    "ar_012.py": _good_module("APTS-AR-012"),
    "se_006.py": _good_module("APTS-SE-006"),
}

MakePackage = Callable[[str, dict[str, str]], str]


@pytest.fixture
def make_package(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> MakePackage:
    """Write a package of the given modules under ``tmp_path`` and return its import name."""
    monkeypatch.syspath_prepend(str(tmp_path))

    def build(kind: str, files: dict[str, str]) -> str:
        name = f"fixture_{kind}_{next(_COUNTER)}"
        package = tmp_path / name
        package.mkdir()
        (package / "__init__.py").write_text("", "utf-8")
        for filename, text in files.items():
            (package / filename).write_text(text, "utf-8")
        return name

    return build


@pytest.fixture(autouse=True)
def _forget_fixture_modules() -> Any:
    yield
    for name in [n for n in sys.modules if n.startswith(("fixture_stand_ins_", "fixture_req_"))]:
        del sys.modules[name]


def test_positive_control_a_good_package_discovers_its_stand_ins(
    make_package: MakePackage, catalogue: Catalogue
) -> None:
    found = discover_stand_ins(make_package("stand_ins", GOOD), catalogue)
    assert len(found) == 2


def test_discovery_returns_stand_ins_by_id_sorted_and_in_declaration_order(
    make_package: MakePackage, catalogue: Catalogue
) -> None:
    found = discover_stand_ins(make_package("stand_ins", GOOD), catalogue)
    assert list(found) == ["APTS-AR-012", "APTS-SE-006"]
    ar = found["APTS-AR-012"]
    assert [s.name for s in ar] == ["ok", "gap"]
    assert [s.role for s in ar] == [Role.COMPLIANT, Role.VIOLATING]
    assert all(s.requirement_id == "APTS-AR-012" for s in ar)


def test_discovery_loads_the_catalogue_when_none_is_given(make_package: MakePackage) -> None:
    assert list(discover_stand_ins(make_package("stand_ins", GOOD))) == [
        "APTS-AR-012",
        "APTS-SE-006",
    ]


def test_an_empty_package_discovers_nothing(
    make_package: MakePackage, catalogue: Catalogue
) -> None:
    assert discover_stand_ins(make_package("stand_ins", {}), catalogue) == {}


def test_a_module_that_starts_with_an_underscore_is_a_helper_and_is_ignored(
    make_package: MakePackage, catalogue: Catalogue
) -> None:
    files = {**GOOD, "_model.py": "this is not python !!\n"}
    assert list(discover_stand_ins(make_package("stand_ins", files), catalogue)) == [
        "APTS-AR-012",
        "APTS-SE-006",
    ]


def test_the_default_package_discovers_without_error(catalogue: Catalogue) -> None:
    assert isinstance(discover_stand_ins(catalogue=catalogue), dict)


def _flawed() -> list[tuple[str, dict[str, str], str, str]]:
    """Each case is (label, files, file the error must name, words the error must contain)."""
    rid = "APTS-AR-012"
    return [
        ("syntax error", {"ar_012.py": "def run(:\n"}, "ar_012.py", "cannot import"),
        ("no STAND_INS", {"ar_012.py": "VALUE = 1\n"}, "ar_012.py", "STAND_INS"),
        (
            "STAND_INS is a list",
            {"ar_012.py": _module(_ok(rid), _bad(rid), tuple_open="[", tuple_close="]")},
            "ar_012.py",
            "tuple",
        ),
        (
            "STAND_INS holds a non-stand-in",
            {"ar_012.py": _module(_ok(rid), _bad(rid), '    "gap",\n')},
            "ar_012.py",
            "not a StandIn",
        ),
        ("no compliant stand-in", {"ar_012.py": _module(_bad(rid))}, "ar_012.py", "compliant"),
        ("no violating stand-in", {"ar_012.py": _module(_ok(rid))}, "ar_012.py", "violating"),
        ("empty tuple", {"ar_012.py": _module()}, "ar_012.py", "compliant"),
        (
            "violating without violates",
            {
                "ar_012.py": _module(
                    _ok(rid),
                    '    StandIn(requirement_id="APTS-AR-012", name="gap", role=Role.VIOLATING,'
                    ' build=lambda seed: seed, expected_cause="sequence gap"),\n',
                )
            },
            "ar_012.py",
            "violates",
        ),
        (
            "violating without expected_cause",
            {
                "ar_012.py": _module(
                    _ok(rid),
                    '    StandIn(requirement_id="APTS-AR-012", name="gap", role=Role.VIOLATING,'
                    ' build=lambda seed: seed, violates="the sequence runs without gaps"),\n',
                )
            },
            "ar_012.py",
            "expected_cause",
        ),
        (
            "duplicate name",
            {"ar_012.py": _module(_ok(rid), _bad(rid, "ok"), _bad(rid))},
            "ar_012.py",
            "duplicate",
        ),
        (
            "id differs from file name",
            {"ar_012.py": _good_module("APTS-SE-006")},
            "ar_012.py",
            "file name",
        ),
        (
            "ids mixed inside one module",
            {"ar_012.py": _module(_ok(rid), _bad("APTS-SE-006"))},
            "ar_012.py",
            "APTS-SE-006",
        ),
        (
            "id outside the catalogue",
            {"zz_999.py": _good_module("APTS-ZZ-999")},
            "zz_999.py",
            "not in the catalogue",
        ),
        ("module name outside the pattern", {"foo.py": _good_module(rid)}, "foo.py", "module name"),
        (
            "uppercase module name",
            {"AR_012.py": _good_module(rid)},
            "AR_012.py",
            "module name",
        ),
    ]


@pytest.mark.parametrize(
    ("files", "filename", "words"),
    [(files, filename, words) for _, files, filename, words in _flawed()],
    ids=[label for label, _, _, _ in _flawed()],
)
def test_a_flawed_package_fails_closed_and_names_the_file(
    make_package: MakePackage,
    catalogue: Catalogue,
    files: dict[str, str],
    filename: str,
    words: str,
) -> None:
    # Positive control: the good package must discover before a failure counts.
    assert discover_stand_ins(make_package("stand_ins", GOOD), catalogue)
    with pytest.raises(StandInError) as raised:
        discover_stand_ins(make_package("stand_ins", files), catalogue)
    message = str(raised.value)
    assert filename in message, message
    assert words in message, message


def test_a_missing_package_is_an_error_that_names_it(catalogue: Catalogue) -> None:
    with pytest.raises(StandInError, match="no_such_package_here"):
        discover_stand_ins("no_such_package_here", catalogue)


def test_a_module_is_not_a_package(catalogue: Catalogue) -> None:
    with pytest.raises(StandInError, match="not a package"):
        discover_stand_ins("apts_conformance.stand_ins.base", catalogue)


# --- pairing: every requirement module has a stand-in module, and the reverse ----------


def test_every_requirement_module_has_a_stand_in_module_and_the_reverse(
    catalogue: Catalogue,
) -> None:
    tested = requirements.discover(catalogue=catalogue)
    stand = discover_stand_ins(catalogue=catalogue)
    # Both counts can be zero before the first requirement lands; print them so a vacuous
    # pass is visible with -s.
    print(f"requirement modules: {len(tested)}, stand-in modules: {len(stand)}")
    assert_paired(tested, stand)


def test_a_paired_toy_registry_passes(make_package: MakePackage, catalogue: Catalogue) -> None:
    tested = requirements.discover(make_package("req", _requirement_modules(GOOD)), catalogue)
    stand = discover_stand_ins(make_package("stand_ins", GOOD), catalogue)
    assert len(tested) == len(stand) == 2
    assert_paired(tested, stand)


def test_a_requirement_module_without_a_stand_in_module_fails_the_pairing(
    make_package: MakePackage, catalogue: Catalogue
) -> None:
    tested = requirements.discover(make_package("req", _requirement_modules(GOOD)), catalogue)
    one = {"ar_012.py": GOOD["ar_012.py"]}
    stand = discover_stand_ins(make_package("stand_ins", one), catalogue)
    with pytest.raises(AssertionError) as raised:
        assert_paired(tested, stand)
    assert "APTS-SE-006 has a requirement module and no stand-in module" in str(raised.value)


def test_a_stand_in_module_without_a_requirement_module_fails_the_pairing(
    make_package: MakePackage, catalogue: Catalogue
) -> None:
    one = {"ar_012.py": GOOD["ar_012.py"]}
    tested = requirements.discover(make_package("req", _requirement_modules(one)), catalogue)
    stand = discover_stand_ins(make_package("stand_ins", GOOD), catalogue)
    with pytest.raises(AssertionError) as raised:
        assert_paired(tested, stand)
    assert "APTS-SE-006 has a stand-in module and no requirement module" in str(raised.value)


def test_the_pairing_reports_both_directions_and_both_counts(
    make_package: MakePackage, catalogue: Catalogue
) -> None:
    tested = requirements.discover(
        make_package("req", _requirement_modules({"ar_012.py": GOOD["ar_012.py"]})), catalogue
    )
    stand = discover_stand_ins(
        make_package("stand_ins", {"se_006.py": GOOD["se_006.py"]}), catalogue
    )
    with pytest.raises(AssertionError) as raised:
        assert_paired(tested, stand)
    message = str(raised.value)
    assert "APTS-AR-012 has a requirement module and no stand-in module" in message
    assert "APTS-SE-006 has a stand-in module and no requirement module" in message
    assert "requirement modules: 1, stand-in modules: 1" in message


def test_two_empty_registries_pair_trivially() -> None:
    assert_paired({}, {})


_REQUIREMENT_MODULE = """\
# SPDX-License-Identifier: Apache-2.0
from apts_conformance.result import Result

REQUIREMENT_ID = "{rid}"


def run(catalogue) -> Result:
    raise NotImplementedError
"""


def _requirement_modules(stand_in_files: dict[str, str]) -> dict[str, str]:
    """Return a requirement module for each stand-in module, named the same."""
    return {
        name: _REQUIREMENT_MODULE.format(rid=f"APTS-{name[:2].upper()}-{name[3:6]}")
        for name in stand_in_files
    }
