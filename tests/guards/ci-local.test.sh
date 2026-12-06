#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Guard test for scripts/ci-local.sh: each required check, broken in a fixture,
# surfaces as [FAIL] with its cause, the other checks still run, and the exit
# status is non-zero. The unbroken fixture passes every check in both modes. A run
# that aborts partway leaves the unfinished checks INCOMPLETE.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 2
source ../../scripts/lib/guard_lib.sh

fixture_new || { printf 'cannot build the fixture\n' >&2; exit 2; }

full_checks=(no-secrets shell-syntax ruff-check ruff-format mypy pytest test-reachability requirement-map guard-tests action-pins)
fast_checks=(no-secrets shell-syntax ruff-check mypy pytest)

# Baseline: both modes pass and print exactly their checks.
fx_ci
assert_rc_zero "$rc" "baseline: full run exits 0"
for check in "${full_checks[@]}"; do
    assert_line "$out" "[PASS] ${check}" "baseline: full run reports [PASS] ${check}"
done
assert_has "$out" "ci-local: PASS (10 of 10 checks)" "baseline: full run prints the verdict"
fx_ci --fast
assert_rc_zero "$rc" "baseline: --fast exits 0"
for check in "${fast_checks[@]}"; do
    assert_line "$out" "[PASS] ${check}" "baseline: --fast reports [PASS] ${check}"
done
assert_has "$out" "ci-local: PASS (5 of 5 checks)" "baseline: --fast prints the verdict"
for check in ruff-format test-reachability guard-tests action-pins; do
    assert_lacks "$out" "] ${check}" "baseline: --fast does not run ${check}"
done

# ruff-check.
printf 'import os\n' >> "$fx/src/apts_conformance/__init__.py"
fx_ci --fast
assert_rc_nonzero "$rc" "unused import: --fast exits non-zero"
assert_line "$out" "[FAIL] ruff-check" "unused import: reports [FAIL] ruff-check"
assert_has "$out" "F401" "unused import: names the rule"
assert_line "$out" "[PASS] mypy" "unused import: the other checks still run"
fx_restore
fx_ci --fast
assert_rc_zero "$rc" "unused import, restored: --fast passes"

# ruff-format: --fast leaves it out, the full run enforces it.
printf '"""Fixture package."""\n\n\ndef add(a:int,b:int)->int:\n    """Return the sum."""\n    return a+b\n' > "$fx/src/apts_conformance/__init__.py"
fx_ci --fast
assert_rc_zero "$rc" "unformatted code: --fast has no format check and passes"
fx_ci
assert_rc_nonzero "$rc" "unformatted code: full run exits non-zero"
assert_line "$out" "[FAIL] ruff-format" "unformatted code: reports [FAIL] ruff-format"
assert_has "$out" "src/apts_conformance/__init__.py" "unformatted code: names the file ruff would reformat"
fx_restore
fx_ci
assert_rc_zero "$rc" "unformatted code, restored: full run passes"

# mypy.
printf '\n\ndef bad() -> int:\n    return "text"\n' >> "$fx/src/apts_conformance/__init__.py"
fx_ci --fast
assert_rc_nonzero "$rc" "type error: --fast exits non-zero"
assert_line "$out" "[FAIL] mypy" "type error: reports [FAIL] mypy"
assert_has "$out" "Incompatible return value type" "type error: names the cause"
fx_restore
fx_ci --fast
assert_rc_zero "$rc" "type error, restored: --fast passes"

# no-secrets through the gate.
printf 'token placeholder %s\n' "$(fake_aws_key)" > "$fx/notes.txt"
git -C "$fx" add notes.txt
fx_ci --fast
assert_rc_nonzero "$rc" "tracked secret: --fast exits non-zero"
assert_line "$out" "[FAIL] no-secrets" "tracked secret: reports [FAIL] no-secrets"
assert_has "$out" "aws-access-key-id at notes.txt:1" "tracked secret: names pattern and file:line"
assert_lacks "$out" "$(fake_aws_key)" "tracked secret: the value is never printed"
assert_line "$out" "[PASS] pytest" "tracked secret: the other checks still run"
fx_restore
fx_ci --fast
assert_rc_zero "$rc" "tracked secret, restored: --fast passes"

# shell-syntax: a parse error, a hook that git would ignore, a hook that is gone.
printf 'if then\n' > "$fx/tests/guards/broken.test.sh"
fx_ci --fast
assert_rc_nonzero "$rc" "shell syntax error: --fast exits non-zero"
assert_line "$out" "[FAIL] shell-syntax" "shell syntax error: reports [FAIL] shell-syntax"
assert_has "$out" "bash -n failed: tests/guards/broken.test.sh" "shell syntax error: names the file"
fx_restore
chmod -x "$fx/.githooks/pre-commit"
fx_ci --fast
assert_rc_nonzero "$rc" "hook without the exec bit: --fast exits non-zero"
assert_line "$out" "[FAIL] shell-syntax" "hook without the exec bit: reports [FAIL] shell-syntax"
assert_has "$out" "not executable: .githooks/pre-commit" "hook without the exec bit: names the hook"
fx_restore
rm "$fx/.githooks/pre-push"
fx_ci --fast
assert_rc_nonzero "$rc" "missing pre-push hook: --fast exits non-zero"
assert_has "$out" "required file missing: .githooks/pre-push" "missing pre-push hook: names the hook"
fx_restore
fx_ci --fast
assert_rc_zero "$rc" "shell-syntax faults, restored: --fast passes"

# guard-tests: one failing guard fails the check, and the others still run.
printf '#!/usr/bin/env bash\nexit 1\n' > "$fx/tests/guards/aaa-failing.test.sh"
rm -f "$fx/.guard-ran"
fx_ci
assert_rc_nonzero "$rc" "failing guard test: full run exits non-zero"
assert_line "$out" "[FAIL] guard-tests" "failing guard test: reports [FAIL] guard-tests"
assert_has "$out" "guard test failed: tests/guards/aaa-failing.test.sh" "failing guard test: names the file"
if [[ -f "$fx/.guard-ran" ]]; then
    guard_ok "failing guard test: the guard after it still ran"
else
    guard_not_ok "failing guard test: the guard after it still ran" "marker file missing"
fi
fx_restore

# Several failures at once are all reported and counted.
printf 'import os\n\n\ndef bad() -> int:\n    return "x"\n' >> "$fx/src/apts_conformance/__init__.py"
printf 'from apts_conformance import add\n\n\ndef test_add() -> None:\n    assert add(1, 2) == 4\n' > "$fx/tests/unit/test_add.py"
fx_ci --fast
assert_rc_nonzero "$rc" "three broken checks: --fast exits non-zero"
assert_line "$out" "[FAIL] ruff-check" "three broken checks: ruff-check FAIL"
assert_line "$out" "[FAIL] mypy" "three broken checks: mypy FAIL"
assert_line "$out" "[FAIL] pytest" "three broken checks: pytest FAIL"
assert_has "$out" "ci-local: FAIL (3 FAIL, 0 INCOMPLETE, 2 PASS)" "three broken checks: the verdict counts them"
fx_restore

# A run that aborts partway: the checks that never ran end INCOMPLETE.
python_bin="$(guard_tool python)"
"$python_bin" - "$fx/scripts/ci-local.sh" <<'PYMUT'
import sys

path = sys.argv[1]
text = open(path).read()
needle = "run_guard_tests() {\n"
assert needle in text
open(path, "w").write(text.replace(needle, needle + '    : "${guard_unbound_variable}"\n', 1))
PYMUT
fx_ci
assert_rc_nonzero "$rc" "script aborts inside a check: full run exits non-zero"
assert_line "$out" "[INCOMPLETE] guard-tests" "script aborts inside a check: the check in flight is INCOMPLETE"
assert_line "$out" "[INCOMPLETE] action-pins" "script aborts inside a check: the check after it is INCOMPLETE, not skipped"
assert_line "$out" "[PASS] pytest" "script aborts inside a check: finished checks keep their status"
assert_lacks "$out" "ci-local: PASS" "script aborts inside a check: the run is not called a pass"
fx_restore
fx_ci
assert_rc_zero "$rc" "script abort, restored: full run passes"

# Arguments.
fx_ci --bogus
assert_rc_eq "$rc" 2 "unknown argument: exits 2"
assert_has "$out" "unknown argument: --bogus" "unknown argument: says so"
fx_ci --fast --fast
assert_rc_eq "$rc" 2 "two arguments: exits 2"
fx_ci --help
assert_rc_zero "$rc" "--help: exits 0"
assert_has "$out" "Usage: scripts/ci-local.sh" "--help: prints the usage"
assert_lacks "$out" "[PASS]" "--help: runs no check"

guard_done
