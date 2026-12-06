#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Guard test for scripts/check_test_reachability.py: a test file that pytest never
# collects, a guard file the runner never globs, zero collected tests, and a
# collection error must each fail with the cause named. The clean fixture must pass.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 2
source ../../scripts/lib/guard_lib.sh

fixture_new || { printf 'cannot build the fixture\n' >&2; exit 2; }
py="$(guard_tool python)"

reach() { fx_run "$py" scripts/check_test_reachability.py; }

reach
assert_rc_zero "$rc" "clean fixture: reachability passes"
assert_has "$out" "check_test_reachability: OK, 1 test(s) in 1 file(s), 1 guard test(s)" "clean fixture: reports the counts"

# Orphan test files: pytest collects nothing from them, so their tests never run.
printf 'def check_it() -> None:\n    assert True\n' > "$fx/tests/unit/test_orphan.py"
mkdir -p "$fx/tests/unit/sub" "$fx/tests/unit/.hidden"
printf 'def not_a_test_name() -> None:\n    assert True\n' > "$fx/tests/unit/sub/thing_test.py"
printf 'def test_in_hidden_dir() -> None:\n    assert True\n' > "$fx/tests/unit/.hidden/test_hidden.py"
printf 'HELPER = 1\n' > "$fx/tests/unit/helpers.py"
printf 'HELPER = 2\n' > "$fx/tests/unit/conftest.py"
reach
assert_rc_eq "$rc" 1 "orphan test files: exits 1"
assert_has "$out" "orphan test file tests/unit/test_orphan.py" "orphan test_*.py is named"
assert_has "$out" "orphan test file tests/unit/sub/thing_test.py" "orphan *_test.py in a subdirectory is named"
assert_has "$out" "orphan test file tests/unit/.hidden/test_hidden.py" "test file in a directory pytest skips is named"
assert_lacks "$out" "helpers.py" "a helper module is not called an orphan"
assert_lacks "$out" "conftest.py" "conftest.py is not called an orphan"
assert_has "$out" "FAIL, 3 unreachable file(s)" "the failure counts three files"
fx_ci
assert_rc_nonzero "$rc" "orphan test files: full ci-local exits non-zero"
assert_line "$out" "[FAIL] test-reachability" "orphan test files: ci-local reports [FAIL] test-reachability"
assert_line "$out" "[PASS] pytest" "orphan test files: pytest alone stays green, which is why this check exists"
fx_restore
reach
assert_rc_zero "$rc" "orphan test files, restored: reachability passes"

# A guard file the runner never globs.
printf '#!/usr/bin/env bash\nexit 1\n' > "$fx/tests/guards/helper.sh"
printf 'notes\n' > "$fx/tests/guards/notes.txt"
reach
assert_rc_eq "$rc" 1 "guard files with the wrong name: exits 1"
assert_has "$out" "tests/guards/helper.sh is not named *.test.sh" "helper.sh is named"
assert_has "$out" "tests/guards/notes.txt is not named *.test.sh" "notes.txt is named"
fx_restore
reach
assert_rc_zero "$rc" "guard files, restored: reachability passes"

# Zero collected tests.
rm "$fx/tests/unit/test_add.py"
reach
assert_rc_eq "$rc" 1 "zero collected tests: exits 1"
assert_has "$out" "zero tests collected from tests/unit" "zero collected tests: names the cause"
fx_restore

# No tests/unit directory.
git -C "$fx" rm -rq tests/unit
reach
assert_rc_eq "$rc" 1 "no tests/unit directory: exits 1"
assert_has "$out" "tests/unit does not exist" "no tests/unit directory: names the cause"
fx_restore

# A collection error is not a verdict: exit 2, never 0.
printf 'import no_such_module_for_this_guard\n\n\ndef test_x() -> None:\n    assert True\n' > "$fx/tests/unit/test_broken.py"
reach
assert_rc_eq "$rc" 2 "collection error: exits 2, not 0"
assert_has "$out" "cannot run" "collection error: says it cannot run"
fx_ci
assert_rc_nonzero "$rc" "collection error: full ci-local exits non-zero"
assert_line "$out" "[INCOMPLETE] test-reachability" "collection error: ci-local reports [INCOMPLETE] test-reachability"
fx_restore
reach
assert_rc_zero "$rc" "collection error, restored: reachability passes"

guard_done
