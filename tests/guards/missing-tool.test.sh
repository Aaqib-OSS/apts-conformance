#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Guard test: a required check that could not run is INCOMPLETE, never PASS and
# never skipped, and the run exits non-zero. Covers a missing tool, a missing tool
# directory, a command that is not found, a crashing tool, a tool that says nothing,
# an interrupted run, and the tool resolution order (APTS_VENV, .venv, PATH).
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 2
source ../../scripts/lib/guard_lib.sh

fixture_new || { printf 'cannot build the fixture\n' >&2; exit 2; }
all_tools=(python ruff mypy pytest)
real_bin="$(dirname "$(guard_tool ruff)")"

# Control: a tool directory that holds every tool passes the full run.
tool_dir_new "${guard_work}/venv-full" "${all_tools[@]}"
fx_run env "APTS_VENV=${tool_dir}" bash scripts/ci-local.sh
assert_rc_zero "$rc" "all tools present: full run exits 0"
assert_has "$out" "ci-local: PASS (10 of 10 checks)" "all tools present: ten checks pass"

# One tool missing: only its checks are INCOMPLETE; the rest still run.
tool_dir_new "${guard_work}/venv-no-ruff" python mypy pytest
fx_run env "APTS_VENV=${tool_dir}" bash scripts/ci-local.sh
assert_rc_nonzero "$rc" "ruff missing: full run exits non-zero"
assert_line "$out" "[INCOMPLETE] ruff-check" "ruff missing: ruff-check is INCOMPLETE"
assert_line "$out" "[INCOMPLETE] ruff-format" "ruff missing: ruff-format is INCOMPLETE"
assert_has "$out" "required tool not found: ruff" "ruff missing: names the tool"
assert_lacks "$out" "[PASS] ruff-check" "ruff missing: ruff-check never reports PASS"
assert_lacks "$out" "[FAIL] ruff-check" "ruff missing: ruff-check is not reported as a FAIL either"
assert_line "$out" "[PASS] mypy" "ruff missing: mypy still ran"
assert_line "$out" "[PASS] pytest" "ruff missing: pytest still ran"
assert_has "$out" "ci-local: INCOMPLETE" "ruff missing: the verdict line says INCOMPLETE"
assert_lacks "$out" "ci-local: PASS" "ruff missing: the run is not called a pass"

tool_dir_new "${guard_work}/venv-no-mypy" python ruff pytest
fx_run env "APTS_VENV=${tool_dir}" bash scripts/ci-local.sh --fast
assert_rc_nonzero "$rc" "mypy missing: --fast exits non-zero"
assert_line "$out" "[INCOMPLETE] mypy" "mypy missing: mypy is INCOMPLETE"

tool_dir_new "${guard_work}/venv-no-pytest" python ruff mypy
fx_run env "APTS_VENV=${tool_dir}" bash scripts/ci-local.sh --fast
assert_rc_nonzero "$rc" "pytest missing: --fast exits non-zero"
assert_line "$out" "[INCOMPLETE] pytest" "pytest missing: pytest is INCOMPLETE"

tool_dir_new "${guard_work}/venv-no-python" ruff mypy pytest
fx_run env "APTS_VENV=${tool_dir}" bash scripts/ci-local.sh
assert_rc_nonzero "$rc" "python missing: full run exits non-zero"
assert_line "$out" "[INCOMPLETE] test-reachability" "python missing: test-reachability is INCOMPLETE"

# Whole tool directory missing: every tool check is INCOMPLETE, the rest still run.
fx_run env "APTS_VENV=${guard_work}/no-such-venv" "PATH=${real_bin}:${PATH}" bash scripts/ci-local.sh
assert_rc_nonzero "$rc" "missing venv directory: full run exits non-zero"
for check in ruff-check ruff-format mypy pytest test-reachability; do
    assert_line "$out" "[INCOMPLETE] ${check}" "missing venv directory: ${check} is INCOMPLETE even with the tools on PATH"
done
for check in no-secrets shell-syntax guard-tests action-pins; do
    assert_line "$out" "[PASS] ${check}" "missing venv directory: ${check} needs no tool and passes"
done

# Command not found, crash and silence are not verdicts.
tool_dir_new "${guard_work}/venv-stub" "${all_tools[@]}"
tool_stub ruff 127
fx_run env "APTS_VENV=${tool_dir}" bash scripts/ci-local.sh --fast
assert_rc_nonzero "$rc" "ruff exits 127 (command not found): exits non-zero"
assert_line "$out" "[INCOMPLETE] ruff-check" "ruff exits 127: INCOMPLETE"
tool_stub ruff 2
fx_run env "APTS_VENV=${tool_dir}" bash scripts/ci-local.sh --fast
assert_line "$out" "[INCOMPLETE] ruff-check" "ruff exits 2 (abnormal termination): INCOMPLETE"
tool_stub ruff 1
fx_run env "APTS_VENV=${tool_dir}" bash scripts/ci-local.sh --fast
assert_line "$out" "[FAIL] ruff-check" "ruff exits 1 (violations): FAIL"
tool_dir_new "${guard_work}/venv-stub" "${all_tools[@]}"
tool_stub pytest 0
fx_run env "APTS_VENV=${tool_dir}" bash scripts/ci-local.sh --fast
assert_rc_nonzero "$rc" "pytest exits 0 and runs nothing: exits non-zero"
assert_line "$out" "[FAIL] pytest" "pytest exits 0 and runs nothing: FAIL"
assert_has "$out" "no test passed" "pytest exits 0 and runs nothing: names the cause"
tool_dir_new "${guard_work}/venv-stub" "${all_tools[@]}"
fx_run env "APTS_VENV=${tool_dir}" bash scripts/ci-local.sh --fast
assert_rc_zero "$rc" "stubs replaced by real wrappers: --fast passes"

# Resolution order: APTS_VENV first, then .venv, then PATH.
log="${guard_work}/tool-log"
: > "$log"
tool_dir_new "${fx}/.venv" "${all_tools[@]}"
fx_run env -u APTS_VENV "GUARD_TOOL_LOG=${log}" "PATH=${real_bin}:${PATH}" bash scripts/ci-local.sh --fast
assert_rc_zero "$rc" ".venv present, APTS_VENV unset: --fast passes"
assert_has "$out" "tools from ${fx}/.venv/bin" ".venv present: the run says it used .venv"
if [[ -s "$log" ]] && /usr/bin/grep -Fxq ruff "$log"; then
    guard_ok ".venv present: the .venv ruff wrapper ran, not the one on PATH"
else
    guard_not_ok ".venv present: the .venv ruff wrapper ran, not the one on PATH" "log: $(cat "$log")"
fi
: > "$log"
tool_dir_new "${guard_work}/venv-other" "${all_tools[@]}"
fx_run env "APTS_VENV=${tool_dir}" "GUARD_TOOL_LOG=${log}" bash scripts/ci-local.sh --fast
assert_rc_zero "$rc" "APTS_VENV set and .venv present: --fast passes"
assert_has "$out" "tools from ${guard_work}/venv-other/bin" "APTS_VENV set: it wins over .venv"
fx_restore

: > "$log"
fx_run env -u APTS_VENV "PATH=${real_bin}:${PATH}" bash scripts/ci-local.sh --fast
assert_rc_zero "$rc" "APTS_VENV unset and .venv absent: PATH is the fallback and --fast passes"
assert_has "$out" "tools from PATH" "PATH fallback: the run says it used PATH"

# Interrupted: SIGTERM to the process group while pytest runs. The check in flight
# and every check after it end INCOMPLETE; nothing is reported as a pass.
cat > "$fx/tests/unit/test_slow.py" <<'PYTEST'
import time
from pathlib import Path


def test_slow() -> None:
    Path(".slow-started").touch()
    time.sleep(120)
PYTEST
git -C "$fx" add -A
git -C "$fx" commit -q -m 'slow test'
run_log="${guard_work}/interrupted.log"
bash -c 'cd "$1" && exec env "${@:3}" setsid bash scripts/ci-local.sh' _ "$fx" _ "${guard_env[@]:1}" > "$run_log" 2>&1 &
pid=$!
waited=0
while [[ ! -f "$fx/.slow-started" && "$waited" -lt 60 ]]; do
    sleep 0.5
    waited=$((waited + 1))
done
out=""
if [[ -f "$fx/.slow-started" ]]; then
    guard_ok "interrupt run: the slow test started"
else
    guard_not_ok "interrupt run: the slow test started" "marker .slow-started never appeared"
fi
pgid="$(ps -o pgid= -p "$pid" 2>/dev/null | tr -d ' ')"
if [[ -n "$pgid" && "$pgid" == "$pid" ]]; then
    kill -TERM -- "-${pgid}"
    guard_ok "interrupt run: SIGTERM sent to the ci-local process group"
else
    guard_not_ok "interrupt run: SIGTERM sent to the ci-local process group" "pid ${pid} is not a group leader (pgid '${pgid}')"
    kill -TERM "$pid" 2>/dev/null
fi
waited=0
while kill -0 "$pid" 2>/dev/null && [[ "$waited" -lt 40 ]]; do
    sleep 0.5
    waited=$((waited + 1))
done
if kill -0 "$pid" 2>/dev/null; then
    kill -KILL -- "-${pid}" 2>/dev/null
    guard_not_ok "interrupt run: ci-local exited after SIGTERM" "still alive after 20 s; killed"
fi
wait "$pid"
rc=$?
out="$(cat "$run_log")"
assert_rc_nonzero "$rc" "interrupt run: ci-local exits non-zero (status ${rc})"
assert_line "$out" "[INCOMPLETE] pytest" "interrupt run: the check in flight is INCOMPLETE"
assert_line "$out" "[INCOMPLETE] test-reachability" "interrupt run: a later check is INCOMPLETE, not skipped"
assert_line "$out" "[INCOMPLETE] action-pins" "interrupt run: the last check is INCOMPLETE, not skipped"
assert_lacks "$out" "[PASS] pytest" "interrupt run: pytest is never PASS"
assert_lacks "$out" "ci-local: PASS" "interrupt run: the run is not called a pass"
assert_line "$out" "[PASS] ruff-format" "interrupt run: a check that finished before the signal keeps its PASS"

guard_done
