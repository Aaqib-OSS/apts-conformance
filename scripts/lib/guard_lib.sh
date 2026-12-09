#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Helpers for tests/guards/*.test.sh. Source this file; do not execute it.
#
# Each guard test builds a throwaway project in a temp directory, breaks one thing,
# and demands a non-zero exit plus the named cause in the output. Each also runs the
# unbroken project and demands a pass. Fake credentials are assembled at run time
# from fragments, so no file in the repository holds a secret-shaped string.

guard_repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
guard_name="$(basename "${BASH_SOURCE[1]}" .test.sh)"

# A hook run by git exports GIT_DIR and friends. Left in place, they would point
# every `git init` and `git commit` below at the real repository.
for guard_var in $(compgen -e | /usr/bin/grep '^GIT_'); do
    unset "$guard_var"
done
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_CONFIG_NOSYSTEM=1

# The fixture runs of scripts/ci-local.sh test the gate's logic on one-test projects, where
# worker processes only add start-up time. tests/guards/speed.test.sh sets its own value.
export APTS_PYTEST_WORKERS=0

guard_work="$(mktemp -d "${TMPDIR:-/tmp}/apts-guard.XXXXXX")" || {
    printf 'guard %s: cannot create a work directory\n' "$guard_name" >&2
    exit 2
}
guard_cleanup() {
    [[ -n "${guard_work:-}" && -d "$guard_work" ]] && rm -rf "$guard_work"
}
trap guard_cleanup EXIT

# Where the real tools live. APTS_VENV wins, then .venv, then PATH.
guard_venv=""
if [[ -n "${APTS_VENV:-}" ]]; then
    guard_venv="$(cd "$APTS_VENV" && pwd)"
elif [[ -d "${guard_repo}/.venv" ]]; then
    guard_venv="${guard_repo}/.venv"
fi
if [[ -n "$guard_venv" ]]; then
    guard_env=(env "APTS_VENV=${guard_venv}")
else
    guard_env=(env -u APTS_VENV)
fi

# Absolute path of a real tool, for wrappers.
guard_tool() {
    if [[ -n "$guard_venv" ]]; then
        printf '%s' "${guard_venv}/bin/$1"
    else
        command -v "$1"
    fi
}

# ---------------------------------------------------------------------------
# Assertions. The run ends non-zero if any fails or if none ran.
# ---------------------------------------------------------------------------

guard_total=0
guard_failed=0

guard_ok() {
    guard_total=$((guard_total + 1))
    printf 'ok %d - %s\n' "$guard_total" "$1"
}

guard_not_ok() {
    guard_total=$((guard_total + 1))
    guard_failed=$((guard_failed + 1))
    printf 'not ok %d - %s\n' "$guard_total" "$1"
    shift
    local line
    for line in "$@"; do
        printf '    %s\n' "$line"
    done
}

# assert_rc_zero rc description
assert_rc_zero() {
    if [[ "$1" -eq 0 ]]; then guard_ok "$2"; else guard_not_ok "$2" "expected exit 0, got $1" "output: ${out:0:600}"; fi
}

# assert_rc_nonzero rc description
assert_rc_nonzero() {
    if [[ "$1" -ne 0 ]]; then guard_ok "$2"; else guard_not_ok "$2" "expected a non-zero exit, got 0" "output: ${out:0:600}"; fi
}

# assert_rc_eq rc expected description
assert_rc_eq() {
    if [[ "$1" -eq "$2" ]]; then guard_ok "$3"; else guard_not_ok "$3" "expected exit $2, got $1" "output: ${out:0:600}"; fi
}

# assert_has text needle description (fixed string)
assert_has() {
    if [[ "$1" == *"$2"* ]]; then guard_ok "$3"; else guard_not_ok "$3" "missing: $2" "output: ${1:0:600}"; fi
}

# assert_lacks text needle description (fixed string)
assert_lacks() {
    if [[ "$1" != *"$2"* ]]; then guard_ok "$3"; else guard_not_ok "$3" "unexpected: $2" "output: ${1:0:600}"; fi
}

# assert_line text line description (exact whole-line match)
assert_line() {
    if /usr/bin/grep -Fxq -- "$2" <<<"$1"; then guard_ok "$3"; else guard_not_ok "$3" "no line equal to: $2" "output: ${1:0:600}"; fi
}

# assert_same actual expected description (exact string equality)
assert_same() {
    if [[ "$1" == "$2" ]]; then guard_ok "$3"; else guard_not_ok "$3" "expected: $2" "actual:   $1"; fi
}

# assert_differs actual other description
assert_differs() {
    if [[ "$1" != "$2" ]]; then guard_ok "$3"; else guard_not_ok "$3" "both are: $1"; fi
}

# assert_count text needle expected description (lines containing a fixed string)
assert_count() {
    local n
    n="$(printf '%s\n' "$1" | /usr/bin/grep -Fc -- "$2")"
    if [[ "$n" -eq "$3" ]]; then guard_ok "$4"; else guard_not_ok "$4" "expected $3 line(s) with '$2', found $n"; fi
}

guard_done() {
    printf 'guard %s: %d assertion(s), %d failed\n' "$guard_name" "$guard_total" "$guard_failed"
    if [[ "$guard_total" -eq 0 || "$guard_failed" -gt 0 ]]; then
        exit 1
    fi
    exit 0
}

# ---------------------------------------------------------------------------
# Fake credentials, built from fragments.
# ---------------------------------------------------------------------------

fake_aws_key() { printf '%s%s' 'AKIA' 'QWERTYUIOPASDFGH'; }
fake_github_token() { printf '%s%s' 'ghp_' 'abcdefghijklmnopqrstuvwxyz0123456789'; }
fake_github_oauth() { printf '%s%s' 'gho_' 'abcdefghijklmnopqrstuvwxyz0123456789'; }
fake_github_pat() { printf '%s%s' 'github_pat_' "$(printf 'A1B2C3D4E5%.0s' 1 2 3 4 5 6 7 8)"; }
fake_pem_header() { printf '%s%s' '-----BEGIN RSA PRIV' 'ATE KEY-----'; }
fake_generic_value() { printf '%s' 'aB3dE5gH7jK9mN1pQ3sT5v'; }
fake_generic_line() { printf '%s = "%s"\n' 'api_key' "$(fake_generic_value)"; }

# ---------------------------------------------------------------------------
# Fixture project: a minimal, valid repository for scripts/ci-local.sh.
# ---------------------------------------------------------------------------

fixture_pin() { printf '%s' '0123456789abcdef0123456789abcdef01234567'; }

# fixture_new: create a valid project in a new directory, committed on main.
# Sets $fx. Every check in `ci-local.sh` passes on it.
fixture_new() {
    fx="$(mktemp -d "${guard_work}/fx.XXXXXX")" || return 1
    mkdir -p "$fx/src/apts_conformance" "$fx/tests/unit" "$fx/tests/guards" "$fx/.github/workflows"
    cat > "$fx/pyproject.toml" <<'PYPROJECT'
[project]
name = "fixture"
version = "0.0.0"
requires-python = ">=3.11"

[tool.ruff]
line-length = 100
target-version = "py311"

[tool.ruff.lint]
select = ["E", "F", "I", "UP", "B"]

[tool.mypy]
python_version = "3.11"
strict = true
files = ["src"]

[tool.pytest.ini_options]
testpaths = ["tests/unit"]
pythonpath = ["src"]
addopts = "-ra --strict-markers"
PYPROJECT
    cat > "$fx/src/apts_conformance/__init__.py" <<'PYSRC'
"""Fixture package."""


def add(a: int, b: int) -> int:
    """Return the sum of a and b."""
    return a + b
PYSRC
    cat > "$fx/tests/unit/test_add.py" <<'PYTEST'
from apts_conformance import add


def test_add() -> None:
    assert add(1, 2) == 3
PYTEST
    cat > "$fx/tests/guards/marker.test.sh" <<'GUARD'
#!/usr/bin/env bash
touch .guard-ran
exit 0
GUARD
    cat > "$fx/.gitignore" <<'IGNORE'
.guard-ran
__pycache__/
.pytest_cache/
.mypy_cache/
.ruff_cache/
.coverage
IGNORE
    printf 'name: ci\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@%s # v1.0.0\n' \
        "$(fixture_pin)" > "$fx/.github/workflows/ci.yml"
    cp -a "${guard_repo}/scripts" "$fx/scripts"
    cp -a "${guard_repo}/.githooks" "$fx/.githooks"
    rm -rf "$fx/scripts/__pycache__"
    # The toy project has no requirement registry, so the real requirement-map check cannot run
    # in it. This file only has to exit 0. tests/guards/requirement-map.test.sh runs the real
    # script against a fixture that has a registry.
    printf '# SPDX-License-Identifier: Apache-2.0\n"""Stand-in for the requirement-map check."""\n' \
        > "$fx/scripts/check_requirement_map.py"
    git -C "$fx" init -q -b main || return 1
    git -C "$fx" config user.name 'Guard Test'
    git -C "$fx" config user.email 'guard@example.invalid'
    git -C "$fx" add -A
    git -C "$fx" commit -q -m 'fixture' || return 1
}

# fx_restore: put $fx back to the committed state, caches included (a stale cache
# can hide an edit of the same size), and demand a clean tree.
fx_restore() {
    git -C "$fx" reset -q --hard HEAD && git -C "$fx" clean -fdxq
    out="$(git -C "$fx" status --porcelain)"
    if [[ -z "$out" ]]; then
        guard_ok "fixture restored: git status is clean"
    else
        guard_not_ok "fixture restored: git status is clean" "status: ${out:0:300}"
    fi
}

# fx_run command...: run inside $fx with the real tools; sets $out (stdout and
# stderr) and $rc.
fx_run() {
    out="$(cd "$fx" && "${guard_env[@]}" "$@" 2>&1)"
    rc=$?
}

# fx_ci args...: run the fixture's scripts/ci-local.sh.
fx_ci() {
    fx_run bash scripts/ci-local.sh "$@"
}

# tool_dir_new dir tool...: create dir/bin holding a wrapper for each named tool that
# runs the real one, as a venv would. Sets $tool_dir to dir. A tool left out of the
# list is missing. When GUARD_TOOL_LOG is set in the environment, each wrapper appends
# its name to that file, which shows which tool directory a run used.
tool_dir_new() {
    local tool
    tool_dir="$1"
    shift
    mkdir -p "${tool_dir}/bin"
    for tool in "$@"; do
        printf '#!/usr/bin/env bash\n[[ -z "${GUARD_TOOL_LOG:-}" ]] || printf "%%s\\n" "%s" >> "$GUARD_TOOL_LOG"\nexec %q "$@"\n' \
            "$tool" "$(guard_tool "$tool")" > "${tool_dir}/bin/${tool}"
        chmod +x "${tool_dir}/bin/${tool}"
    done
}

# tool_stub tool status: replace a wrapper in $tool_dir with one that only exits
# with status.
tool_stub() {
    printf '#!/usr/bin/env bash\nexit %d\n' "$2" > "${tool_dir}/bin/$1"
    chmod +x "${tool_dir}/bin/$1"
}
