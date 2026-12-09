#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# ci-local.sh: the quality gate. CI runs this exact script, so a green local run
# means a green CI job.
#
# Usage: scripts/ci-local.sh [--fast | --install-hooks | --help]
#
#   (no flag)        full: every check below
#   --fast           the pre-commit subset: no-secrets, shell-syntax, ruff-check, mypy, pytest
#   --install-hooks  point git at .githooks (core.hooksPath) and exit; runs no check
#
# Every required check ends as exactly one of:
#   PASS        the tool ran to completion and found nothing
#   FAIL        the tool ran to completion and reported a violation
#   INCOMPLETE  the check did not finish: tool missing, command not found, crash,
#               interrupted, or aborted before it ran
# and prints one line "[STATUS] name". The script exits 0 only when every required
# check is PASS. A check that did not run is INCOMPLETE, never PASS and never skipped.
#
# Tools resolve from $APTS_VENV/bin (default: .venv). PATH is the fallback only when
# APTS_VENV is unset and .venv does not exist. A relative APTS_VENV is relative to
# the repository root.
set -uo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
    sed -n '2,/^set -uo/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'
}

mode="full"
case "${1:-}" in
    "") ;;
    --fast) mode="fast" ;;
    --help | -h)
        usage
        exit 0
        ;;
    --install-hooks)
        for hook in pre-commit pre-push; do
            if [[ ! -x "${repo_root}/.githooks/${hook}" ]]; then
                printf 'ci-local: .githooks/%s is missing or not executable; git ignores such a hook\n' "$hook" >&2
                exit 1
            fi
        done
        git -C "$repo_root" config core.hooksPath .githooks || exit 1
        installed="$(git -C "$repo_root" config --get core.hooksPath)"
        if [[ "$installed" != ".githooks" ]]; then
            printf 'ci-local: core.hooksPath reads back as "%s", expected ".githooks"\n' "$installed" >&2
            exit 1
        fi
        printf 'ci-local: set git config core.hooksPath to .githooks in %s\n' "$repo_root"
        printf 'ci-local: pre-commit runs the secret scan and the --fast checks; pre-push runs the full gate\n'
        printf 'ci-local: undo with: git config --unset core.hooksPath\n'
        exit 0
        ;;
    *)
        printf 'ci-local: unknown argument: %s\n' "$1" >&2
        usage >&2
        exit 2
        ;;
esac
if [[ $# -gt 1 ]]; then
    printf 'ci-local: expected at most one argument\n' >&2
    exit 2
fi

cd "$repo_root" || exit 2

# ---------------------------------------------------------------------------
# Tool resolution
# ---------------------------------------------------------------------------

tool_dir=""
if [[ -n "${APTS_VENV:-}" ]]; then
    venv_abs="$(cd "$APTS_VENV" 2>/dev/null && pwd)" || venv_abs="${APTS_VENV%/}"
    tool_dir="${venv_abs}/bin"
    export APTS_VENV="$venv_abs"
elif [[ -d "${repo_root}/.venv" ]]; then
    tool_dir="${repo_root}/.venv/bin"
    export APTS_VENV="${repo_root}/.venv"
fi

# Prints the path of tool $1, or nothing. With a venv, only the venv counts.
resolve_tool() {
    local name="$1"
    if [[ -n "$tool_dir" ]]; then
        [[ -f "${tool_dir}/${name}" && -x "${tool_dir}/${name}" ]] && printf '%s' "${tool_dir}/${name}"
    else
        command -v "$name"
    fi
    return 0
}

tool_source() {
    if [[ -n "$tool_dir" ]]; then printf '%s' "$tool_dir"; else printf 'PATH'; fi
}

resolve_python() {
    local candidate found
    for candidate in python python3; do
        found="$(resolve_tool "$candidate")"
        if [[ -n "$found" ]]; then
            printf '%s' "$found"
            return 0
        fi
    done
    return 0
}

# ---------------------------------------------------------------------------
# Result tracking
# ---------------------------------------------------------------------------

if [[ "$mode" == "fast" ]]; then
    planned=(no-secrets shell-syntax ruff-check mypy pytest)
else
    planned=(no-secrets shell-syntax ruff-check ruff-format mypy pytest test-reachability requirement-map guard-tests action-pins)
fi

declare -A STATUS=()
interrupted=0
scratch="$(mktemp -d)" || {
    printf 'ci-local: cannot create a scratch directory\n' >&2
    exit 2
}

record() {
    local name="$1" status="$2" detail="${3:-}"
    STATUS["$name"]="$status"
    printf '[%s] %s\n' "$status" "$name"
    [[ -z "$detail" ]] || printf '    %s\n' "$detail"
}

finish() {
    local code=$?
    trap - EXIT INT TERM HUP
    local name status pass=0 fail=0 incomplete=0
    for name in "${planned[@]}"; do
        if [[ -z "${STATUS[$name]:-}" ]]; then
            record "$name" INCOMPLETE "the check never finished (interrupted or aborted)"
        fi
    done
    printf '\n=========================================\n'
    printf ' ci-local summary (%s)\n' "$mode"
    printf '=========================================\n'
    for name in "${planned[@]}"; do
        status="${STATUS[$name]}"
        printf '[%s] %s\n' "$status" "$name"
        case "$status" in
            PASS) pass=$((pass + 1)) ;;
            FAIL) fail=$((fail + 1)) ;;
            *) incomplete=$((incomplete + 1)) ;;
        esac
    done
    printf '=========================================\n'
    [[ -z "$scratch" ]] || rm -rf "$scratch"
    if [[ "$fail" -eq 0 && "$incomplete" -eq 0 && "$pass" -gt 0 && "$interrupted" -eq 0 ]]; then
        printf 'ci-local: PASS (%d of %d checks)\n' "$pass" "${#planned[@]}"
        exit 0
    fi
    if [[ "$fail" -gt 0 ]]; then
        printf 'ci-local: FAIL (%d FAIL, %d INCOMPLETE, %d PASS)\n' "$fail" "$incomplete" "$pass"
    else
        printf 'ci-local: INCOMPLETE (%d INCOMPLETE, %d PASS): a check that did not run is not a pass\n' "$incomplete" "$pass"
    fi
    if [[ "$interrupted" -ne 0 ]]; then exit "$interrupted"; fi
    if [[ "$code" -ne 0 ]]; then exit "$code"; fi
    exit 1
}

on_signal() {
    interrupted="$1"
    exit "$1"
}

trap finish EXIT
trap 'on_signal 130' INT
trap 'on_signal 143' TERM
trap 'on_signal 129' HUP

# Run one required check. $1 name, $2 the exit codes that mean "FAIL" (the tool ran
# and objected), then the command. Any other non-zero status means the tool did
# not run to completion: INCOMPLETE.
run_check() {
    local name="$1" fail_codes="$2" rc code
    shift 2
    printf '\n==> %s\n' "$name"
    "$@"
    rc=$?
    if [[ "$rc" -eq 0 ]]; then
        record "$name" PASS
        return 0
    fi
    for code in $fail_codes; do
        if [[ "$rc" -eq "$code" ]]; then
            record "$name" FAIL "exit status ${rc}"
            return 0
        fi
    done
    record "$name" INCOMPLETE "exit status ${rc} is not a verdict (127 means command not found, 126 not executable, 128+ a signal)"
    return 0
}

missing_tool() {
    record "$1" INCOMPLETE "required tool not found: $2 (looked in $(tool_source))"
}

# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

check_shell_syntax() {
    local files=() file bad=0 hook
    shopt -s nullglob globstar
    files=(scripts/**/*.sh tests/**/*.sh .githooks/*)
    shopt -u nullglob globstar
    if [[ ${#files[@]} -eq 0 ]]; then
        printf 'no shell scripts or hooks found: expected scripts/, .githooks/ and tests/guards/\n' >&2
        return 1
    fi
    for file in "${files[@]}"; do
        [[ -f "$file" ]] || continue
        if ! bash -n "$file"; then
            printf 'bash -n failed: %s\n' "$file" >&2
            bad=1
        fi
    done
    # git skips a hook that is not executable, so a missing exec bit is a silent no-gate.
    for hook in .githooks/pre-commit .githooks/pre-push scripts/ci-local.sh scripts/check_no_secrets.sh; do
        if [[ ! -f "$hook" ]]; then
            printf 'required file missing: %s\n' "$hook" >&2
            bad=1
        elif [[ ! -x "$hook" ]]; then
            printf 'not executable: %s\n' "$hook" >&2
            bad=1
        fi
    done
    printf 'checked %d shell file(s)\n' "${#files[@]}"
    return "$bad"
}

run_pytest() {
    local pytest_bin="$1" out rc
    shift
    out="${scratch}/pytest.out"
    if [[ ! -d tests/unit ]]; then
        printf 'ci-local: zero tests: tests/unit does not exist\n' >&2
        return 5
    fi
    "$pytest_bin" "$@" 2>&1 | tee "$out"
    rc="${PIPESTATUS[0]}"
    if [[ "$rc" -eq 5 ]]; then
        printf 'ci-local: zero tests collected; a suite with no tests proves nothing\n' >&2
    fi
    if [[ "$rc" -eq 0 ]] && ! grep -Eq '(^|[^0-9])[1-9][0-9]* passed' "$out"; then
        printf 'ci-local: pytest exited 0 but no test passed (everything skipped or deselected)\n' >&2
        return 1
    fi
    return "$rc"
}

# Sets the array named $1 to the pytest arguments that spread the tests over worker
# processes. The same tests run either way; xdist only shortens the wall clock. $2 is the
# python that must import xdist. APTS_PYTEST_WORKERS sets the worker count (default: the
# CPU count, at most 8, so the timing tests keep their margin); 0 forces one process.
pytest_workers_args() {
    local -n out_args="$1"
    local python_bin="$2" count="${APTS_PYTEST_WORKERS:-}"
    out_args=()
    if [[ "$count" == "0" ]]; then
        return 0
    fi
    if [[ -z "$python_bin" ]] || ! "$python_bin" -c 'import xdist' >/dev/null 2>&1; then
        printf 'ci-local: pytest-xdist is not installed, so pytest runs in one process (much slower); pip install -e ".[dev]" adds it\n'
        return 0
    fi
    if [[ -z "$count" ]]; then
        count="$(nproc 2>/dev/null || echo 4)"
        if [[ "$count" -gt 8 ]]; then
            count=8
        fi
    fi
    out_args=(-n "$count" --dist worksteal)
}

# The guard test files run side by side, at most APTS_GUARD_JOBS at a time (default: the
# CPU count, at most 4; 1 runs them one after the other). Each file builds its own work
# directory and its own fixture repositories, so they share nothing. A file that dies
# without leaving an exit status counts as failed.
run_guard_tests() {
    local guards=() guard index=0 running=0 failed=0 limit="${APTS_GUARD_JOBS:-}" rc
    shopt -s nullglob
    guards=(tests/guards/*.test.sh)
    shopt -u nullglob
    if [[ ${#guards[@]} -eq 0 ]]; then
        printf 'zero guard tests found: tests/guards/*.test.sh matches nothing\n' >&2
        return 1
    fi
    if [[ -z "$limit" ]]; then
        limit="$(nproc 2>/dev/null || echo 2)"
        if [[ "$limit" -gt 4 ]]; then
            limit=4
        fi
    fi
    mkdir -p "${scratch}/guards" || return 1
    for guard in "${guards[@]}"; do
        index=$((index + 1))
        (
            bash "$guard" > "${scratch}/guards/${index}.out" 2>&1
            printf '%s\n' "$?" > "${scratch}/guards/${index}.rc"
        ) &
        running=$((running + 1))
        if [[ "$running" -ge "$limit" ]]; then
            wait -n
            running=$((running - 1))
        fi
    done
    wait
    index=0
    for guard in "${guards[@]}"; do
        index=$((index + 1))
        printf -- '--- %s\n' "$guard"
        cat "${scratch}/guards/${index}.out" 2>/dev/null
        rc="$(cat "${scratch}/guards/${index}.rc" 2>/dev/null)"
        if [[ "$rc" != "0" ]]; then
            printf 'guard test failed: %s (exit status %s)\n' "$guard" "${rc:-unknown}" >&2
            failed=$((failed + 1))
        fi
    done
    printf 'ran %d guard test file(s), %d failed\n' "${#guards[@]}" "$failed"
    [[ "$failed" -eq 0 ]]
}

run_planned() {
    local name="$1" tool python_bin workers
    case "$name" in
        no-secrets)
            run_check "$name" "1" bash scripts/check_no_secrets.sh --all
            ;;
        shell-syntax)
            run_check "$name" "1" check_shell_syntax
            ;;
        ruff-check)
            tool="$(resolve_tool ruff)"
            [[ -n "$tool" ]] || { missing_tool "$name" ruff; return 0; }
            run_check "$name" "1" "$tool" check .
            ;;
        ruff-format)
            tool="$(resolve_tool ruff)"
            [[ -n "$tool" ]] || { missing_tool "$name" ruff; return 0; }
            run_check "$name" "1" "$tool" format --check .
            ;;
        mypy)
            tool="$(resolve_tool mypy)"
            [[ -n "$tool" ]] || { missing_tool "$name" mypy; return 0; }
            run_check "$name" "1" "$tool"
            ;;
        pytest)
            tool="$(resolve_tool pytest)"
            [[ -n "$tool" ]] || { missing_tool "$name" pytest; return 0; }
            python_bin="$(resolve_python)"
            workers=()
            pytest_workers_args workers "$python_bin"
            if [[ "$mode" == "fast" ]]; then
                run_check "$name" "1 5" run_pytest "$tool" tests/unit "${workers[@]}"
            else
                run_check "$name" "1 5" run_pytest "$tool" tests/unit "${workers[@]}" \
                    --cov=src/apts_conformance --cov-fail-under=90
            fi
            ;;
        test-reachability)
            python_bin="$(resolve_python)"
            [[ -n "$python_bin" ]] || { missing_tool "$name" python; return 0; }
            run_check "$name" "1" "$python_bin" scripts/check_test_reachability.py
            ;;
        requirement-map)
            python_bin="$(resolve_python)"
            [[ -n "$python_bin" ]] || { missing_tool "$name" python; return 0; }
            run_check "$name" "1" "$python_bin" scripts/check_requirement_map.py
            ;;
        guard-tests)
            run_check "$name" "1" run_guard_tests
            ;;
        action-pins)
            run_check "$name" "1" bash scripts/verify_action_pins.sh
            ;;
        *)
            record "$name" INCOMPLETE "no implementation for this planned check"
            ;;
    esac
}

printf 'ci-local: %s run, tools from %s\n' "$mode" "$(tool_source)"
for name in "${planned[@]}"; do
    run_planned "$name"
done
exit 0
