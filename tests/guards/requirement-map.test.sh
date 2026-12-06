#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Guard test for scripts/check_requirement_map.py: a requirement module without a test
# file, a test file without a module, an unknown requirement id, a hand-edited map, a
# citation to a symbol that no longer exists, a module the registry cannot import and a
# directory listing that disagrees with discovery must each fail with the cause named.
# The compliant fixture must pass, and every case must pass again once restored.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 2
source ../../scripts/lib/guard_lib.sh

fixture_new || { printf 'cannot build the fixture\n' >&2; exit 2; }
py="$(guard_tool python)"

req_dir="src/apts_conformance/requirements"
stand_dir="src/apts_conformance/stand_ins"
test_dir="tests/unit/requirements"
map_file="docs/requirement-map.md"

# edit_file path old new: replace the one occurrence of old with new, or stop the test.
# A mutation that changed nothing would let its case pass for the wrong reason.
edit_file() {
    "$py" - "$1" "$2" "$3" <<'PYEDIT' || { printf 'edit_file: cannot edit %s\n' "$1" >&2; exit 2; }
import sys

path, old, new = sys.argv[1:4]
text = open(path, encoding="utf-8").read()
if text.count(old) != 1:
    sys.exit(f"{path}: expected exactly one occurrence of {old!r}, found {text.count(old)}")
open(path, "w", encoding="utf-8").write(text.replace(old, new, 1))
PYEDIT
}

# overlay_registry: turn the minimal fixture into a project with a requirement registry:
# the toolkit sources, the pinned catalogue and two toy requirement modules, each with a
# stand-in module and a test file. The real requirement and stand-in modules stay out, so
# the cases below do not change when a requirement merges.
overlay_registry() {
    cp "${guard_repo}/scripts/check_requirement_map.py" "$fx/scripts/check_requirement_map.py" || return 1
    rm -rf "$fx/src/apts_conformance"
    cp -a "${guard_repo}/src/apts_conformance" "$fx/src/apts_conformance" || return 1
    find "$fx/src" -name __pycache__ -prune -exec rm -rf {} +
    find "$fx/$req_dir" "$fx/$stand_dir" -maxdepth 1 -name '[a-z][a-z]_[0-9][0-9][0-9].py' -delete
    printf '\n\ndef add(a: int, b: int) -> int:\n    return a + b\n' >> "$fx/src/apts_conformance/__init__.py"
    cp -a "${guard_repo}/standard" "$fx/standard" || return 1
    mkdir -p "$fx/$test_dir" "$fx/docs"

    cat > "$fx/$req_dir/ar_012.py" <<'PYMOD'
# SPDX-License-Identifier: Apache-2.0
"""Toy requirement module for the requirement-map guard test."""

from apts_conformance.catalogue import Catalogue
from apts_conformance.result import Result

REQUIREMENT_ID = "APTS-AR-012"


def evaluate(catalogue: Catalogue) -> Result:
    raise NotImplementedError


def run(catalogue: Catalogue) -> Result:
    return evaluate(catalogue)
PYMOD
    cat > "$fx/$req_dir/ho_010.py" <<'PYMOD'
# SPDX-License-Identifier: Apache-2.0
"""Toy requirement module without an evaluate function."""

from apts_conformance.catalogue import Catalogue
from apts_conformance.result import Result

REQUIREMENT_ID = "APTS-HO-010"


def run(catalogue: Catalogue) -> Result:
    raise NotImplementedError
PYMOD

    local id
    for id in ar_012:APTS-AR-012 ho_010:APTS-HO-010; do
        cat > "$fx/$stand_dir/${id%%:*}.py" <<PYSTAND
# SPDX-License-Identifier: Apache-2.0
"""Toy stand-ins for ${id##*:}."""

from apts_conformance.stand_ins.base import Role, StandIn


def _build(seed: int) -> int:
    return seed


STAND_INS = (
    StandIn(requirement_id="${id##*:}", name="${id%%:*}-compliant", role=Role.COMPLIANT, build=_build),
    StandIn(
        requirement_id="${id##*:}",
        name="${id%%:*}-violating",
        role=Role.VIOLATING,
        build=_build,
        violates="a toy verification point",
        expected_cause="toy cause",
    ),
)
PYSTAND
    done

    cat > "$fx/$test_dir/test_ar_012.py" <<'PYTEST'
from apts_conformance.requirements import ar_012


def test_declares_its_id() -> None:
    assert ar_012.REQUIREMENT_ID == "APTS-AR-012"


class TestRun:
    def test_run_is_callable(self) -> None:
        assert callable(ar_012.run)
PYTEST
    cat > "$fx/$test_dir/test_ho_010.py" <<'PYTEST'
from apts_conformance.requirements import ho_010


def test_declares_its_id() -> None:
    assert ho_010.REQUIREMENT_ID == "APTS-HO-010"


def test_run_is_callable() -> None:
    assert callable(ho_010.run)
PYTEST
    (cd "$fx" && "$py" scripts/check_requirement_map.py --write >/dev/null 2>&1)
    git -C "$fx" add -A
    git -C "$fx" commit -q --amend -m 'fixture with a requirement registry'
}

overlay_registry || { printf 'cannot build the registry overlay\n' >&2; exit 2; }
if [[ ! -f "$fx/$map_file" ]]; then
    printf 'the script did not write %s; the fixture has no map\n' "$map_file" >&2
fi

req_map() { fx_run "$py" scripts/check_requirement_map.py "$@"; }

# Through the gate: stub the tools that cost time, keep python real. The stubbed pytest
# prints a passing line, so the gate verdict depends on requirement-map alone.
ci_venv="${guard_work}/ci-venv"
tool_dir_new "$ci_venv" python ruff mypy pytest
tool_stub ruff 0
tool_stub mypy 0
printf '#!/usr/bin/env bash\necho "1 passed"\nexit 0\n' > "${ci_venv}/bin/pytest"
req_ci() { fx_run env "APTS_VENV=${ci_venv}" bash scripts/ci-local.sh "$@"; }

# ---------------------------------------------------------------------------
# The compliant fixture.
# ---------------------------------------------------------------------------
req_map
assert_rc_zero "$rc" "compliant fixture: the check passes"
assert_has "$out" "check_requirement_map: OK" "compliant fixture: prints OK"
modules=0
if [[ "$out" =~ OK,\ ([0-9]+)\ of\ ([0-9]+)\ catalogue\ requirements\ have\ a\ module ]]; then
    modules="${BASH_REMATCH[1]}"
fi
if [[ "$modules" -ge 2 ]]; then
    guard_ok "positive control: the check counts at least 2 modules before any violation (counted ${modules})"
else
    guard_not_ok "positive control: the check counts at least 2 modules before any violation" "counted ${modules}" "output: ${out:0:300}"
fi
assert_has "$out" "tier 1:" "compliant fixture: the counts come by tier"

map_text="$(<"$fx/$map_file")"
assert_has "$map_text" "# Requirement map" "map: has its title"
assert_has "$map_text" "$modules of " "map: states the computed count"
assert_has "$map_text" "catalogue requirements have a module" "map: states the count sentence"
assert_has "$map_text" "## APTS-AR-012" "map: lists APTS-AR-012"
assert_has "$map_text" "## APTS-HO-010" "map: lists APTS-HO-010"
assert_has "$map_text" "\`${req_dir}/ar_012.py::REQUIREMENT_ID\`" "map: cites REQUIREMENT_ID"
assert_has "$map_text" "\`${req_dir}/ar_012.py::run\`" "map: cites run"
assert_has "$map_text" "\`${req_dir}/ar_012.py::evaluate\`" "map: cites evaluate when the module defines it"
assert_lacks "$map_text" "ho_010.py::evaluate" "map: cites no evaluate when the module has none"
assert_has "$map_text" "\`${stand_dir}/ar_012.py::STAND_INS\`" "map: cites STAND_INS"
assert_has "$map_text" "\`ar_012-compliant\`" "map: lists the compliant stand-in by name"
assert_has "$map_text" "\`ar_012-violating\`" "map: lists the violating stand-in by name"
assert_has "$map_text" "\`${test_dir}/test_ar_012.py::test_declares_its_id\`" "map: cites a test function"
assert_has "$map_text" "\`${test_dir}/test_ar_012.py::TestRun::test_run_is_callable\`" "map: cites a test method as Class::method"
assert_has "$map_text" "python scripts/check_requirement_map.py --write" "map: states how to regenerate it"
assert_has "$map_text" "After a rebase" "map: states the cost of a rebase"

before="$(cksum < "$fx/$map_file")"
req_map --write
assert_rc_zero "$rc" "--write on a current tree: exits 0"
assert_same "$(cksum < "$fx/$map_file")" "$before" "--write on a current tree: the file stays byte for byte the same"
req_map
assert_rc_zero "$rc" "after --write: the check passes"
pycache="$(find "$fx" -name __pycache__ -not -path '*/.git/*')"
assert_same "$pycache" "" "the check writes no bytecode into the tree"

# Modules whose name starts with an underscore are helpers, not requirements: the registries skip them.
printf 'HELPER = 1\n' > "$fx/$req_dir/_helpers.py"
printf 'HELPER = 2\n' > "$fx/$stand_dir/_model.py"
req_map
assert_rc_zero "$rc" "underscore helpers in requirements/ and stand_ins/: the check passes"
assert_has "$out" "OK, ${modules} of " "underscore helpers: they are not counted as requirement modules"
fx_restore

# The versioned id form is out of scope: it is negative input elsewhere and must not fail here.
printf '\n# negative input: APTS-v0.1.0-SE-006\n' >> "$fx/$test_dir/test_ho_010.py"
req_map
assert_rc_zero "$rc" "versioned id form in a test: not scanned, the check passes"
fx_restore

# A new requirement module with its stand-ins and its test: the map is stale until it is
# regenerated, then current, and it lists the new requirement.
for dir in "$req_dir" "$stand_dir" "$test_dir"; do
    prefix=""
    [[ "$dir" == "$test_dir" ]] && prefix="test_"
    sed -e 's/APTS-HO-010/APTS-SE-006/g' -e 's/ho_010/se_006/g' \
        "$fx/$dir/${prefix}ho_010.py" > "$fx/$dir/${prefix}se_006.py"
done
req_map
assert_rc_eq "$rc" 1 "new requirement module, map not regenerated: exits 1"
assert_has "$out" "${map_file} differs from the generated text at line" "new requirement module: the stale map is named"
req_map --write
assert_rc_zero "$rc" "new requirement module: --write regenerates the map"
req_map
assert_rc_zero "$rc" "new requirement module, regenerated: the check passes"
assert_has "$out" "OK, $((modules + 1)) of " "new requirement module: the count rises by one"
assert_has "$(<"$fx/$map_file")" "## APTS-SE-006" "new requirement module: the map lists it"
fx_restore

# ---------------------------------------------------------------------------
# A requirement module without a test, and the reverse.
# ---------------------------------------------------------------------------
rm "$fx/$test_dir/test_ho_010.py"
req_map
assert_rc_eq "$rc" 1 "deleted test file: exits 1"
assert_has "$out" "${req_dir}/ho_010.py has no test file ${test_dir}/test_ho_010.py" "deleted test file: names the module and the missing file"
req_ci
assert_rc_nonzero "$rc" "deleted test file: full ci-local exits non-zero"
assert_line "$out" "[FAIL] requirement-map" "deleted test file: ci-local reports [FAIL] requirement-map"
fx_restore
req_map
assert_rc_zero "$rc" "deleted test file, restored: the check passes"
req_ci
assert_rc_zero "$rc" "restored: full ci-local exits 0"
assert_line "$out" "[PASS] requirement-map" "restored: ci-local reports [PASS] requirement-map"
assert_has "$out" "ci-local: PASS (10 of 10 checks)" "restored: ci-local counts ten checks"

printf 'def helper() -> None:\n    pass\n' > "$fx/$test_dir/test_ho_010.py"
req_map
assert_rc_eq "$rc" 1 "test file without a test function: exits 1"
assert_has "$out" "${test_dir}/test_ho_010.py holds no test_ function" "test file without a test function: names the file"
fx_restore

printf 'def test_x() -> None:\n    assert True\n' > "$fx/$test_dir/test_se_006.py"
req_map
assert_rc_eq "$rc" 1 "orphan test file: exits 1"
assert_has "$out" "${test_dir}/test_se_006.py has no requirement module ${req_dir}/se_006.py" "orphan test file: names the file and the module it lacks"
fx_restore
req_map
assert_rc_zero "$rc" "orphan test file, restored: the check passes"

# ---------------------------------------------------------------------------
# A requirement id that is not in the catalogue.
# ---------------------------------------------------------------------------
edit_file "$fx/$test_dir/test_ho_010.py" '== "APTS-HO-010"' '== "APTS-SE-066"'
req_map
assert_rc_eq "$rc" 1 "mistyped id in a test: exits 1"
assert_has "$out" "${test_dir}/test_ho_010.py:5: APTS-SE-066 is not in the catalogue" "mistyped id in a test: names file, line and id"
fx_restore

printf '\n# see APTS-SE-0066\n' >> "$fx/$test_dir/test_ho_010.py"
req_map
assert_rc_eq "$rc" 1 "four-digit id in a test: exits 1"
assert_has "$out" "APTS-SE-0066 is not in the catalogue" "four-digit id in a test: the id is named whole"
fx_restore

printf '\n# see APTS-SE-066\n' >> "$fx/$req_dir/ar_012.py"
req_map
assert_rc_eq "$rc" 1 "mistyped id in a requirement module: exits 1"
assert_has "$out" "${req_dir}/ar_012.py:" "mistyped id in a requirement module: names the file"
assert_has "$out" "APTS-SE-066 is not in the catalogue" "mistyped id in a requirement module: names the id"
fx_restore

printf '\n# see APTS-SE-066\n' >> "$fx/$stand_dir/ar_012.py"
req_map
assert_rc_eq "$rc" 1 "mistyped id in a stand-in module: exits 1"
assert_has "$out" "${stand_dir}/ar_012.py:" "mistyped id in a stand-in module: names the file"
fx_restore
req_map
assert_rc_zero "$rc" "mistyped ids, restored: the check passes"

# ---------------------------------------------------------------------------
# Stand-in pairing.
# ---------------------------------------------------------------------------
rm "$fx/$stand_dir/ho_010.py"
req_map
assert_rc_eq "$rc" 1 "requirement module without a stand-in module: exits 1"
assert_has "$out" "APTS-HO-010 has a requirement module ${req_dir}/ho_010.py but no stand-in module ${stand_dir}/ho_010.py" "requirement module without a stand-in module: names both files"
fx_restore

sed -e 's/APTS-HO-010/APTS-SE-006/g' -e 's/ho_010/se_006/g' "$fx/$stand_dir/ho_010.py" > "$fx/$stand_dir/se_006.py"
req_map
assert_rc_eq "$rc" 1 "stand-in module without a requirement module: exits 1"
assert_has "$out" "${stand_dir}/se_006.py has no requirement module ${req_dir}/se_006.py" "stand-in module without a requirement module: names both files"
fx_restore

# ---------------------------------------------------------------------------
# The committed map.
# ---------------------------------------------------------------------------
rm "$fx/$map_file"
req_map
assert_rc_eq "$rc" 1 "missing map: exits 1"
assert_has "$out" "${map_file} does not exist" "missing map: names the file"
assert_has "$out" "python scripts/check_requirement_map.py --write" "missing map: names the command that writes it"
req_map --write
assert_rc_zero "$rc" "missing map: --write recreates it"
req_map
assert_rc_zero "$rc" "missing map, recreated: the check passes"
fx_restore

edited_line="$("$py" - "$fx/$map_file" <<'PYMUT'
import sys

path = sys.argv[1]
lines = open(path, encoding="utf-8").read().split("\n")
index = next(i for i, line in enumerate(lines) if line.startswith("- Tier: "))
lines[index] = "- Tier: 9"
open(path, "w", encoding="utf-8").write("\n".join(lines))
print(index + 1)
PYMUT
)"
req_map
assert_rc_eq "$rc" 1 "hand-edited map value: exits 1 although every citation resolves"
assert_has "$out" "${map_file} differs from the generated text at line ${edited_line}" "hand-edited map value: names the first differing line"
assert_has "$out" "- Tier: 9" "hand-edited map value: shows the committed line"
req_ci
assert_line "$out" "[FAIL] requirement-map" "hand-edited map value: ci-local reports [FAIL] requirement-map"
req_map --write
assert_rc_zero "$rc" "hand-edited map value: --write regenerates the file"
req_map
assert_rc_zero "$rc" "hand-edited map value, regenerated: the check passes"
fx_restore

# A citation pointed at a function that does not exist, with the rest of the file current.
edit_file "$fx/$map_file" "ar_012.py::evaluate" "ar_012.py::evaluate_renamed"
req_map
assert_rc_eq "$rc" 1 "citation to a renamed function: exits 1"
assert_has "$out" "${map_file}:" "citation to a renamed function: names the map line"
assert_has "$out" "${req_dir}/ar_012.py does not define evaluate_renamed" "citation to a renamed function: names the file and the symbol"
fx_restore

# A citation to a file that does not exist, and one that leaves the repository.
edit_file "$fx/$map_file" "${stand_dir}/ar_012.py::STAND_INS" "${stand_dir}/gone.py::STAND_INS"
req_map
assert_rc_eq "$rc" 1 "citation to a missing file: exits 1"
assert_has "$out" "${stand_dir}/gone.py does not exist" "citation to a missing file: names the file"
fx_restore
edit_file "$fx/$map_file" "${stand_dir}/ar_012.py::STAND_INS" "../../etc/passwd.py::STAND_INS"
req_map
assert_rc_eq "$rc" 1 "citation outside the repository: exits 1"
assert_has "$out" "leaves the repository" "citation outside the repository: says so"
fx_restore

# A test function renamed without regenerating the map: the old citation no longer resolves.
edit_file "$fx/$test_dir/test_ho_010.py" "def test_run_is_callable" "def test_run_is_renamed"
req_map
assert_rc_eq "$rc" 1 "test function renamed, map stale: exits 1"
assert_has "$out" "${test_dir}/test_ho_010.py does not define test_run_is_callable" "test function renamed: the stale citation is named"
req_map --write
assert_rc_zero "$rc" "test function renamed: --write regenerates the map"
req_map
assert_rc_zero "$rc" "test function renamed, regenerated: the check passes"
fx_restore

# --write never records a broken tree.
rm "$fx/$test_dir/test_ho_010.py"
before="$(cksum < "$fx/$map_file")"
req_map --write
assert_rc_eq "$rc" 1 "--write on a tree with a missing test file: exits 1"
assert_has "$out" "${req_dir}/ho_010.py has no test file" "--write on a broken tree: names the cause"
assert_same "$(cksum < "$fx/$map_file")" "$before" "--write on a broken tree: the committed map is untouched"
fx_restore

# ---------------------------------------------------------------------------
# The directory listing against discovery.
# ---------------------------------------------------------------------------
edit_file "$fx/$req_dir/__init__.py" $'        name = info.name\n' $'        name = info.name\n        if name == "ho_010":\n            continue\n'
req_map
assert_rc_eq "$rc" 1 "registry that skips a module silently: exits 1"
assert_has "$out" "the directory lists 2 requirement module(s) but discover() returned 1" "silently skipped module: names both counts"
assert_has "$out" "not registered: ho_010.py" "silently skipped module: names the file"
fx_restore

# ---------------------------------------------------------------------------
# Cannot run: exit 2, never 0.
# ---------------------------------------------------------------------------
printf 'raise RuntimeError("boom")\n' > "$fx/$req_dir/qq_001.py"
req_map
assert_rc_eq "$rc" 2 "a module the registry cannot import: exits 2"
assert_has "$out" "cannot run" "unimportable module: says it cannot run"
assert_has "$out" "qq_001.py" "unimportable module: names the file"
req_ci
assert_rc_nonzero "$rc" "unimportable module: full ci-local exits non-zero"
assert_line "$out" "[INCOMPLETE] requirement-map" "unimportable module: ci-local reports [INCOMPLETE] requirement-map"
fx_restore

printf ' ' >> "$fx/standard/apts_requirements.json"
req_map
assert_rc_eq "$rc" 2 "catalogue that fails its digest: exits 2"
assert_has "$out" "cannot run" "catalogue that fails its digest: says it cannot run"
fx_restore

req_map --root "${guard_work}/no-such-root"
assert_rc_eq "$rc" 2 "--root that does not exist: exits 2"
req_map --bogus
assert_rc_eq "$rc" 2 "unknown argument: exits 2"
rm -rf "$fx/src/apts_conformance/stand_ins"
req_map
assert_rc_eq "$rc" 2 "registry package missing: exits 2"
fx_restore

tool_dir_new "${guard_work}/venv-no-python" ruff mypy pytest
fx_run env "APTS_VENV=${tool_dir}" bash scripts/ci-local.sh
assert_line "$out" "[INCOMPLETE] requirement-map" "python missing: ci-local reports [INCOMPLETE] requirement-map"

# ---------------------------------------------------------------------------
# Zero modules proves nothing.
# ---------------------------------------------------------------------------
rm "$fx/$req_dir/ar_012.py" "$fx/$req_dir/ho_010.py" "$fx/$stand_dir/ar_012.py" "$fx/$stand_dir/ho_010.py"
rm "$fx/$test_dir/test_ar_012.py" "$fx/$test_dir/test_ho_010.py"
req_map
assert_rc_eq "$rc" 1 "no requirement module: exits 1"
assert_has "$out" "no requirement module found" "no requirement module: names the cause"
fx_restore
req_map
assert_rc_zero "$rc" "no requirement module, restored: the check passes"

guard_done
