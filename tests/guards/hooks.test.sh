#!/usr/bin/env bash
# Guard test for the git hooks. --install-hooks sets core.hooksPath. With the hooks
# installed, pre-commit blocks a staged fake secret before any other check runs and
# blocks a lint failure; pre-push blocks a push that the fast pre-commit subset let
# through. Every block leaves HEAD (or the remote) where it was; the repaired change
# then goes through.
set -uo pipefail
# shellcheck source=../../scripts/lib/guard_lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../../scripts/lib/guard_lib.sh"

fixture_new || { printf 'cannot build the fixture\n' >&2; exit 2; }

head_of() { git -C "$fx" rev-parse HEAD; }

# Control: hooks are not installed yet, so a staged secret commits. The hook, not
# some other setting, is what blocks it later.
out="$(git -C "$fx" config --get core.hooksPath)"
rc=$?
assert_rc_eq "$rc" 1 "before install: core.hooksPath is unset"
before="$(head_of)"
printf '%s\n' "$(fake_aws_key)" > "$fx/leak.txt"
git -C "$fx" add leak.txt
fx_run git commit -q -m "control: no hook installed"
assert_rc_zero "$rc" "before install: a commit with a staged secret goes through (control)"
git -C "$fx" reset -q --hard "$before"
git -C "$fx" clean -fdxq

# --install-hooks refuses a hook git would ignore, and leaves the config alone.
chmod -x "$fx/.githooks/pre-push"
fx_ci --install-hooks
assert_rc_eq "$rc" 1 "install with a non-executable hook: exits 1"
assert_has "$out" ".githooks/pre-push is missing or not executable" "install with a non-executable hook: names it"
out="$(git -C "$fx" config --get core.hooksPath)"
rc=$?
assert_rc_eq "$rc" 1 "install with a non-executable hook: core.hooksPath stays unset"
chmod +x "$fx/.githooks/pre-push"

# --install-hooks.
fx_ci --install-hooks
assert_rc_zero "$rc" "--install-hooks: exits 0"
assert_has "$out" "set git config core.hooksPath to .githooks" "--install-hooks: prints what it did"
assert_has "$out" "git config --unset core.hooksPath" "--install-hooks: prints how to undo it"
installed="$(git -C "$fx" config --get core.hooksPath)"
assert_rc_eq "$?" 0 "--install-hooks: core.hooksPath is now set"
assert_has "|${installed}|" "|.githooks|" "--install-hooks: core.hooksPath reads back as .githooks"
assert_lacks "$out" "[PASS]" "--install-hooks: runs no check"

# pre-commit blocks a staged fake secret, and stops before the other checks.
before="$(head_of)"
printf 'line one\n%s\n' "$(fake_aws_key)" > "$fx/leak.txt"
git -C "$fx" add leak.txt
fx_run git commit -q -m "add a leak"
assert_rc_nonzero "$rc" "pre-commit: a staged fake secret blocks the commit"
assert_has "$out" "[pre-commit] scripts/check_no_secrets.sh --staged" "pre-commit: the secret scan runs first"
assert_has "$out" "check_no_secrets: aws-access-key-id at leak.txt:2" "pre-commit: names pattern and file:line"
assert_lacks "$out" "$(fake_aws_key)" "pre-commit: the value is never printed"
assert_lacks "$out" "[pre-commit] scripts/ci-local.sh --fast" "pre-commit: the fast checks do not run after a secret"
[[ "$(head_of)" == "$before" ]] && guard_ok "pre-commit: HEAD did not move" || guard_not_ok "pre-commit: HEAD did not move"
git -C "$fx" reset -q
rm -f "$fx/leak.txt"

# pre-commit blocks a lint failure from the fast subset.
printf 'import os\n' >> "$fx/src/apts_conformance/__init__.py"
git -C "$fx" add -A
fx_run git commit -q -m "unused import"
assert_rc_nonzero "$rc" "pre-commit: a lint failure blocks the commit"
assert_line "$out" "[FAIL] ruff-check" "pre-commit: names the failing check"
[[ "$(head_of)" == "$before" ]] && guard_ok "pre-commit: HEAD did not move after the lint failure" || guard_not_ok "pre-commit: HEAD did not move after the lint failure"
fx_restore

# A clean commit goes through, from a subdirectory too.
printf '\n\n# a comment\n' >> "$fx/src/apts_conformance/__init__.py"
git -C "$fx" add -A
fx_run bash -c 'cd src/apts_conformance && git commit -q -m "add a comment"'
assert_rc_zero "$rc" "pre-commit: a clean change commits, run from a subdirectory"
assert_has "$out" "[pre-commit] OK" "pre-commit: reports OK"
assert_has "$out" "ci-local: PASS (5 of 5 checks)" "pre-commit: the fast subset passed"
[[ "$(head_of)" != "$before" ]] && guard_ok "pre-commit: HEAD moved" || guard_not_ok "pre-commit: HEAD moved"

# pre-push: the full gate. Unformatted code passes the fast pre-commit subset and is
# stopped on the way out.
remote="${guard_work}/remote.git"
git init -q --bare -b main "$remote"
git -C "$fx" remote add origin "$remote"
fx_run git push -q origin main
assert_rc_zero "$rc" "pre-push: a clean tree pushes"
assert_has "$out" "[pre-push] scripts/ci-local.sh" "pre-push: runs the full gate"
assert_has "$out" "ci-local: PASS (9 of 9 checks)" "pre-push: all nine checks passed"
pushed="$(head_of)"
[[ "$(git -C "$remote" rev-parse main)" == "$pushed" ]] && guard_ok "pre-push: the remote has the pushed commit" || guard_not_ok "pre-push: the remote has the pushed commit"

printf '"""Fixture package."""\n\n\ndef add(a:int,b:int)->int:\n    """Return the sum."""\n    return a+b\n' > "$fx/src/apts_conformance/__init__.py"
git -C "$fx" add -A
fx_run git commit -q -m "unformatted"
assert_rc_zero "$rc" "pre-commit: unformatted code passes the fast subset"
fx_run git push -q origin main
assert_rc_nonzero "$rc" "pre-push: unformatted code blocks the push"
assert_line "$out" "[FAIL] ruff-format" "pre-push: names the failing check"
[[ "$(git -C "$remote" rev-parse main)" == "$pushed" ]] && guard_ok "pre-push: the remote head did not move" || guard_not_ok "pre-push: the remote head did not move"

printf '"""Fixture package."""\n\n\ndef add(a: int, b: int) -> int:\n    """Return the sum."""\n    return a + b\n' > "$fx/src/apts_conformance/__init__.py"
git -C "$fx" add -A
fx_run git commit -q -m "format"
assert_rc_zero "$rc" "pre-push, repaired: the fix commits"
fx_run git push -q origin main
assert_rc_zero "$rc" "pre-push, repaired: the push goes through"
[[ "$(git -C "$remote" rev-parse main)" == "$(head_of)" ]] && guard_ok "pre-push, repaired: the remote has the fix" || guard_not_ok "pre-push, repaired: the remote has the fix"

guard_done
