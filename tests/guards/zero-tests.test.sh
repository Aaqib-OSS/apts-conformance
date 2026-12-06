#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Guard test: a run that executes no test is FAIL, never PASS. Covers zero unit
# tests (none collected, no directory, only skipped tests), a failing test, the
# coverage floor, and zero guard tests.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 2
source ../../scripts/lib/guard_lib.sh

fixture_new || { printf 'cannot build the fixture\n' >&2; exit 2; }

fx_ci --fast
assert_rc_zero "$rc" "baseline: --fast passes"
assert_line "$out" "[PASS] pytest" "baseline: --fast reports [PASS] pytest"

# Zero collected tests.
rm "$fx/tests/unit/test_add.py"
fx_ci --fast
assert_rc_nonzero "$rc" "no test file: --fast exits non-zero"
assert_line "$out" "[FAIL] pytest" "no test file: --fast reports [FAIL] pytest"
assert_has "$out" "zero tests collected" "no test file: the output names the cause"
assert_line "$out" "[PASS] ruff-check" "no test file: other checks still run and pass"
fx_ci
assert_rc_nonzero "$rc" "no test file: full run exits non-zero"
assert_line "$out" "[FAIL] pytest" "no test file: full run reports [FAIL] pytest"
assert_line "$out" "[FAIL] test-reachability" "no test file: full run reports [FAIL] test-reachability"
assert_has "$out" "zero tests collected from tests/unit" "no test file: reachability names the cause"
fx_restore
fx_ci --fast
assert_rc_zero "$rc" "no test file, restored: --fast passes"

# No tests/unit directory at all.
git -C "$fx" rm -rq tests/unit
rm -rf "$fx/tests/unit" # git rm leaves a directory that only holds __pycache__
fx_ci --fast
assert_rc_nonzero "$rc" "no tests/unit directory: --fast exits non-zero"
assert_line "$out" "[FAIL] pytest" "no tests/unit directory: reports [FAIL] pytest"
assert_has "$out" "tests/unit does not exist" "no tests/unit directory: names the cause"
fx_restore

# A test file whose functions are not tests.
printf 'def check_add() -> None:\n    assert 1 + 2 == 3\n' > "$fx/tests/unit/test_add.py"
fx_ci --fast
assert_rc_nonzero "$rc" "test file with no test function: --fast exits non-zero"
assert_line "$out" "[FAIL] pytest" "test file with no test function: reports [FAIL] pytest"
fx_restore

# Every collected test is skipped: nothing proved anything.
cat > "$fx/tests/unit/test_add.py" <<'PYTEST'
import pytest


@pytest.mark.skip(reason="fixture")
def test_add() -> None:
    assert 1 + 2 == 3
PYTEST
fx_ci --fast
assert_rc_nonzero "$rc" "only skipped tests: --fast exits non-zero"
assert_line "$out" "[FAIL] pytest" "only skipped tests: reports [FAIL] pytest"
assert_has "$out" "no test passed" "only skipped tests: names the cause"
fx_restore

# A failing test is FAIL and the other checks still report.
printf 'from apts_conformance import add\n\n\ndef test_add() -> None:\n    assert add(1, 2) == 4\n' > "$fx/tests/unit/test_add.py"
fx_ci --fast
assert_rc_nonzero "$rc" "failing test: --fast exits non-zero"
assert_line "$out" "[FAIL] pytest" "failing test: reports [FAIL] pytest"
assert_line "$out" "[PASS] mypy" "failing test: mypy still ran and passed"
fx_restore
fx_ci --fast
assert_rc_zero "$rc" "failing test, restored: --fast passes"

# Coverage floor: enforced in full mode, absent from --fast.
{
    printf '\n\ndef untested(x: int) -> int:\n'
    for i in $(seq 1 30); do printf '    x = x + %d\n' "$i"; done
    printf '    return x\n'
} >> "$fx/src/apts_conformance/__init__.py"
fx_ci --fast
assert_rc_zero "$rc" "uncovered code: --fast has no coverage floor and passes"
fx_ci
assert_rc_nonzero "$rc" "uncovered code: full run exits non-zero"
assert_line "$out" "[FAIL] pytest" "uncovered code: full run reports [FAIL] pytest"
assert_has "$out" "Required test coverage of 90% not reached" "uncovered code: names the coverage floor"
fx_restore
fx_ci
assert_rc_zero "$rc" "uncovered code, restored: full run passes"
assert_has "$out" "Required test coverage of 90% reached" "uncovered code, restored: the floor was enforced"

# Zero guard tests.
rm "$fx/tests/guards/marker.test.sh"
fx_ci
assert_rc_nonzero "$rc" "no guard test: full run exits non-zero"
assert_line "$out" "[FAIL] guard-tests" "no guard test: reports [FAIL] guard-tests"
assert_has "$out" "zero guard tests found" "no guard test: names the cause"
fx_restore
rm -f "$fx/.guard-ran"
fx_ci
assert_rc_zero "$rc" "no guard test, restored: full run passes"
if [[ -f "$fx/.guard-ran" ]]; then
    guard_ok "restored full run executed the fixture guard test"
else
    guard_not_ok "restored full run executed the fixture guard test" "marker file missing"
fi

guard_done
