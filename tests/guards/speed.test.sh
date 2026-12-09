#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Guard test: the gate spreads pytest over worker processes and runs the guard test files
# side by side, and neither shortcut turns a failure into a pass. Covers the worker count
# (explicit, off, default), a python that cannot import xdist, a failing and a skipped-only
# suite under workers, the order of the guard output, the job limit, a failing guard file
# and a guard file that dies without an exit status.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 2
source ../../scripts/lib/guard_lib.sh

fixture_new || { printf 'cannot build the fixture\n' >&2; exit 2; }
all_tools=(python ruff mypy pytest)
argslog="${guard_work}/pytest-args"

# A pytest wrapper that logs its arguments and then runs the real pytest.
pytest_recorder() {
    printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$*" >> "%s"\nexec %q "$@"\n' \
        "$argslog" "$(guard_tool pytest)" > "${tool_dir}/bin/pytest"
    chmod +x "${tool_dir}/bin/pytest"
}

tool_dir_new "${guard_work}/venv" "${all_tools[@]}"
pytest_recorder
venv="$tool_dir"

# --- the worker count ----------------------------------------------------------------

: > "$argslog"
fx_run env "APTS_VENV=${venv}" APTS_PYTEST_WORKERS=2 bash scripts/ci-local.sh --fast
args="$(cat "$argslog")"
assert_rc_zero "$rc" "two workers: --fast exits 0"
assert_line "$out" "[PASS] pytest" "two workers: pytest passes"
assert_has "$args" "-n 2 --dist worksteal" "two workers: pytest gets -n 2 --dist worksteal"
assert_count "$args" "tests/unit" 1 "two workers: pytest ran once"

: > "$argslog"
fx_run env "APTS_VENV=${venv}" APTS_PYTEST_WORKERS=0 bash scripts/ci-local.sh --fast
args="$(cat "$argslog")"
assert_rc_zero "$rc" "workers off: --fast exits 0"
assert_lacks "$args" "-n " "workers off: pytest gets no -n"
assert_lacks "$args" "--dist" "workers off: pytest gets no --dist"
assert_lacks "$out" "pytest-xdist is not installed" "workers off: the run does not complain about xdist"

: > "$argslog"
fx_run env -u APTS_PYTEST_WORKERS "APTS_VENV=${venv}" bash scripts/ci-local.sh --fast
args="$(cat "$argslog")"
assert_rc_zero "$rc" "default workers: --fast exits 0"
if [[ "$args" =~ -n\ ([0-9]+)\ --dist\ worksteal ]] && [[ "${BASH_REMATCH[1]}" -ge 1 && "${BASH_REMATCH[1]}" -le 8 ]]; then
    guard_ok "default workers: pytest gets between 1 and 8 workers (${BASH_REMATCH[1]})"
else
    guard_not_ok "default workers: pytest gets between 1 and 8 workers" "arguments: ${args}"
fi

: > "$argslog"
fx_run env "APTS_VENV=${venv}" APTS_PYTEST_WORKERS=2 bash scripts/ci-local.sh
args="$(cat "$argslog")"
assert_rc_zero "$rc" "two workers: the full run exits 0"
assert_has "$args" "-n 2 --dist worksteal" "full run: workers and coverage in one call (workers)"
assert_has "$args" "--cov-fail-under=90" "full run: workers and coverage in one call (coverage)"

# --- a python that cannot import xdist ------------------------------------------------

tool_dir_new "${guard_work}/venv-no-xdist" "${all_tools[@]}"
pytest_recorder
printf '#!/usr/bin/env bash\nif [[ "${1:-}" == "-c" && "${2:-}" == *xdist* ]]; then exit 1; fi\nexec %q "$@"\n' \
    "$(guard_tool python)" > "${tool_dir}/bin/python"
chmod +x "${tool_dir}/bin/python"
: > "$argslog"
fx_run env "APTS_VENV=${tool_dir}" APTS_PYTEST_WORKERS=2 bash scripts/ci-local.sh --fast
args="$(cat "$argslog")"
assert_rc_zero "$rc" "no xdist: --fast still exits 0, the tests run in one process"
assert_line "$out" "[PASS] pytest" "no xdist: pytest passes"
assert_has "$out" "pytest-xdist is not installed" "no xdist: the run says why it is slower"
assert_lacks "$args" "-n " "no xdist: pytest gets no -n"

# --- a failing and a skipped-only suite under workers -------------------------------------

printf 'def test_broken() -> None:\n    assert 1 == 2\n' > "${fx}/tests/unit/test_broken.py"
fx_run env "APTS_VENV=${venv}" APTS_PYTEST_WORKERS=2 bash scripts/ci-local.sh --fast
assert_rc_nonzero "$rc" "failing test under workers: exits non-zero"
assert_line "$out" "[FAIL] pytest" "failing test under workers: pytest FAIL"
rm -f "${fx}/tests/unit/test_broken.py"
fx_restore

rm -f "${fx}/tests/unit/test_add.py"
printf 'import pytest\n\n\n@pytest.mark.skip(reason="fixture")\ndef test_skipped() -> None:\n    pass\n' > "${fx}/tests/unit/test_skipped.py"
fx_run env "APTS_VENV=${venv}" APTS_PYTEST_WORKERS=2 bash scripts/ci-local.sh --fast
assert_rc_nonzero "$rc" "only skipped tests under workers: exits non-zero"
assert_line "$out" "[FAIL] pytest" "only skipped tests under workers: pytest FAIL"
fx_restore

# --- the guard test files side by side -------------------------------------------------

order_log="${guard_work}/guard-order"
add_guard() { # name body
    printf '#!/usr/bin/env bash\n%s\n' "$2" > "${fx}/tests/guards/${1}.test.sh"
}
add_slow_guards() {
    local name
    for name in a b c d; do
        add_guard "$name" "printf 'start\\n' >> \"\$GUARD_ORDER_LOG\"; sleep 2; printf 'end\\n' >> \"\$GUARD_ORDER_LOG\"; printf 'guard %s ran\\n' '${name}'"
    done
}
# starts_before_first_end: how many guard files had started when the first one ended.
starts_before_first_end() {
    awk '$0 == "end" { exit } $0 == "start" { n++ } END { print n + 0 }' "$order_log"
}

add_slow_guards
: > "$order_log"
fx_run env "APTS_VENV=${venv}" "GUARD_ORDER_LOG=${order_log}" APTS_GUARD_JOBS=3 bash scripts/ci-local.sh
assert_rc_zero "$rc" "three guard jobs: the full run exits 0"
started="$(starts_before_first_end)"
if [[ "$started" -ge 2 ]]; then
    guard_ok "three guard jobs: at least two files were running at once (${started})"
else
    guard_not_ok "three guard jobs: at least two files were running at once" "files started before the first one ended: ${started}"
fi
shown="$(/usr/bin/grep -E '^--- tests/guards/' <<<"$out" | tr '\n' ' ')"
assert_same "$shown" "--- tests/guards/a.test.sh --- tests/guards/b.test.sh --- tests/guards/c.test.sh --- tests/guards/d.test.sh --- tests/guards/marker.test.sh " "three guard jobs: the output keeps the order of the file names"
assert_has "$out" "ran 5 guard test file(s), 0 failed" "three guard jobs: all five files ran"
body="$(/usr/bin/grep -E '^(--- tests/guards/[a-d]\.test\.sh|guard [a-d] ran)$' <<<"$out" | tr '\n' '|')"
assert_same "$body" "--- tests/guards/a.test.sh|guard a ran|--- tests/guards/b.test.sh|guard b ran|--- tests/guards/c.test.sh|guard c ran|--- tests/guards/d.test.sh|guard d ran|" "three guard jobs: each file's output sits under its own heading"
fx_restore

add_slow_guards
: > "$order_log"
fx_run env "APTS_VENV=${venv}" "GUARD_ORDER_LOG=${order_log}" APTS_GUARD_JOBS=1 bash scripts/ci-local.sh
assert_rc_zero "$rc" "one guard job: the full run exits 0"
assert_same "$(starts_before_first_end)" "1" "one guard job: the files run one after the other"
fx_restore

# --- a guard file that fails, and one that dies without an exit status ----------------------

add_guard a "printf 'boom: this guard found a problem\\n'; exit 1"
fx_run env "APTS_VENV=${venv}" bash scripts/ci-local.sh
assert_rc_nonzero "$rc" "a failing guard file: the full run exits non-zero"
assert_line "$out" "[FAIL] guard-tests" "a failing guard file: guard-tests FAIL"
assert_has "$out" "boom: this guard found a problem" "a failing guard file: its output is shown"
assert_has "$out" "ran 2 guard test file(s), 1 failed" "a failing guard file: the count says one failed"
fx_restore

add_guard a 'kill -KILL $$'
fx_run env "APTS_VENV=${venv}" bash scripts/ci-local.sh
assert_rc_nonzero "$rc" "a guard file killed by a signal: the full run exits non-zero"
assert_line "$out" "[FAIL] guard-tests" "a guard file killed by a signal: guard-tests FAIL"
assert_has "$out" "ran 2 guard test file(s), 1 failed" "a guard file killed by a signal: it counts as failed"
fx_restore

# Killing the subshell that runs the file leaves no exit status behind.
add_guard a 'kill -KILL $PPID'
fx_run env "APTS_VENV=${venv}" bash scripts/ci-local.sh
assert_rc_nonzero "$rc" "a guard file with no exit status: the full run exits non-zero"
assert_line "$out" "[FAIL] guard-tests" "a guard file with no exit status: guard-tests FAIL"
assert_has "$out" "ran 2 guard test file(s), 1 failed" "a guard file with no exit status: it counts as failed"
assert_has "$out" "exit status unknown" "a guard file with no exit status: the message says so"
fx_restore

guard_done
