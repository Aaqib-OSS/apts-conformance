#!/usr/bin/env bash
# Guard test for scripts/check_no_secrets.sh. Break a fixture repository, demand a
# non-zero exit and the named pattern and file:line, then restore and demand a pass.
set -uo pipefail
# shellcheck source=../../scripts/lib/guard_lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../../scripts/lib/guard_lib.sh"

fixture_new || { printf 'cannot build the fixture\n' >&2; exit 2; }

fx_run bash scripts/check_no_secrets.sh --staged
assert_rc_zero "$rc" "clean fixture: --staged passes (nothing staged)"
fx_run bash scripts/check_no_secrets.sh --all
assert_rc_zero "$rc" "clean fixture: --all passes"
assert_has "$out" "check_no_secrets: OK" "clean fixture: --all says OK"

# pattern | function printing the whole offending line | function printing the secret
specs=(
    "aws-access-key-id|fake_aws_key|fake_aws_key"
    "github-token|fake_github_token|fake_github_token"
    "github-token|fake_github_oauth|fake_github_oauth"
    "github-fine-grained-token|fake_github_pat|fake_github_pat"
    "private-key-block|fake_pem_header|fake_pem_header"
    "generic-credential-assignment|fake_generic_line|fake_generic_value"
)
for spec in "${specs[@]}"; do
    IFS='|' read -r pattern body_fn secret_fn <<< "$spec"
    secret="$("$secret_fn")"
    label="${pattern} via ${body_fn}"

    printf 'line one\nline two\n%s\n' "$("$body_fn")" > "$fx/leak.txt"
    git -C "$fx" add leak.txt
    fx_run bash scripts/check_no_secrets.sh --staged
    assert_rc_eq "$rc" 1 "${label}: --staged exits 1"
    assert_has "$out" "check_no_secrets: ${pattern} at leak.txt:3" "${label}: --staged names pattern and file:line"
    assert_lacks "$out" "$secret" "${label}: --staged never prints the value"

    fx_run bash scripts/check_no_secrets.sh --all
    assert_rc_eq "$rc" 1 "${label}: --all exits 1"
    assert_has "$out" "check_no_secrets: ${pattern} at leak.txt:3" "${label}: --all names pattern and file:line"
    assert_lacks "$out" "$secret" "${label}: --all never prints the value"

    git -C "$fx" reset -q
    rm -f "$fx/leak.txt"
    fx_run bash scripts/check_no_secrets.sh --staged
    assert_rc_zero "$rc" "${label}: restored, --staged passes"
    fx_run bash scripts/check_no_secrets.sh --all
    assert_rc_zero "$rc" "${label}: restored, --all passes"
done

# The commit records the staged bytes, not the working tree.
printf '%s\n' "$(fake_aws_key)" > "$fx/leak.txt"
git -C "$fx" add leak.txt
printf 'clean again\n' > "$fx/leak.txt"
fx_run bash scripts/check_no_secrets.sh --staged
assert_rc_eq "$rc" 1 "secret staged, working tree cleaned: --staged still exits 1"
assert_has "$out" "aws-access-key-id at leak.txt:1" "secret staged, working tree cleaned: names the staged blob"
git -C "$fx" reset -q
rm -f "$fx/leak.txt"

# Allowlist: a deliberate fixture is ignored, narrowly.
mkdir -p "$fx/fixtures"
printf 'fixtures/fake.txt:aws-access-key-id\n' >> "$fx/scripts/secrets-allowlist.txt"
printf '%s\n' "$(fake_aws_key)" > "$fx/fixtures/fake.txt"
git -C "$fx" add fixtures/fake.txt
fx_run bash scripts/check_no_secrets.sh --staged
assert_rc_zero "$rc" "allowlisted path and pattern: --staged ignores it"
fx_run bash scripts/check_no_secrets.sh --all
assert_rc_zero "$rc" "allowlisted path and pattern: --all ignores it"

printf '%s\n' "$(fake_aws_key)" > "$fx/other.txt"
git -C "$fx" add other.txt
fx_run bash scripts/check_no_secrets.sh --all
assert_rc_eq "$rc" 1 "same value in a path that is not allowlisted: exits 1"
assert_has "$out" "aws-access-key-id at other.txt:1" "same value elsewhere: names the other path"
assert_lacks "$out" "fixtures/fake.txt" "same value elsewhere: the allowlisted path stays quiet"
git -C "$fx" reset -q other.txt
rm -f "$fx/other.txt"

printf '%s\n' "$(fake_github_token)" >> "$fx/fixtures/fake.txt"
git -C "$fx" add fixtures/fake.txt
fx_run bash scripts/check_no_secrets.sh --all
assert_rc_eq "$rc" 1 "allowlist covers one pattern only: another pattern in the same file exits 1"
assert_has "$out" "github-token at fixtures/fake.txt:2" "allowlist covers one pattern only: names github-token"

# A malformed allowlist is an error, never a silent pass.
git -C "$fx" reset -q
printf 'fixtures/fake.txt:aws-access-key-id\n' > "$fx/scripts/secrets-allowlist.txt"
printf 'clean\n' > "$fx/fixtures/fake.txt"
for bad in 'no-colon-here' 'fixtures/fake.txt:not-a-pattern' '*:*' 'two words:aws-access-key-id'; do
    printf '%s\n' "$bad" > "$fx/scripts/secrets-allowlist.txt"
    fx_run bash scripts/check_no_secrets.sh --all
    assert_rc_eq "$rc" 2 "malformed allowlist line '${bad}': exits 2, not 0"
    assert_has "$out" "cannot run" "malformed allowlist line '${bad}': says it cannot run"
done
printf '# only comments\n\n' > "$fx/scripts/secrets-allowlist.txt"
fx_run bash scripts/check_no_secrets.sh --all
assert_rc_zero "$rc" "allowlist with only comments and blank lines: passes"

# Usage and environment errors refuse rather than pass.
fx_run bash scripts/check_no_secrets.sh
assert_rc_eq "$rc" 2 "no argument: exits 2"
fx_run bash scripts/check_no_secrets.sh --bogus
assert_rc_eq "$rc" 2 "unknown argument: exits 2"

plain="${guard_work}/plain"
mkdir -p "${plain}/scripts"
cp "${guard_repo}/scripts/check_no_secrets.sh" "${plain}/scripts/"
out="$(cd "$plain" && GIT_CEILING_DIRECTORIES="$guard_work" bash scripts/check_no_secrets.sh --all 2>&1)"
rc=$?
assert_rc_eq "$rc" 2 "outside a git work tree: exits 2"
assert_has "$out" "not inside a git work tree" "outside a git work tree: says why"

guard_done
