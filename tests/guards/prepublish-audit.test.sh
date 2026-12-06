#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Guard test for scripts/prepublish_audit.sh. Each check gets a clean repository
# that exits 0, then one break that exits 1 and names the check, then a restore
# that exits 0 again. A check that cannot run must exit 2, never 0. Every fake
# secret and private term is made up, and no output may repeat one.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 2
source ../../scripts/lib/guard_lib.sh

audit_script="${guard_repo}/scripts/prepublish_audit.sh"
id_ok_name='Fixture Author'
id_ok_email='12345+fixture@users.noreply.github.com'
term_a='private-name-example'
term_b='Example-Secret-Token'
tool_a='tool-name-example'

# ---------------------------------------------------------------------------
# Fixture construction. The template is built once and copied per case.
# ---------------------------------------------------------------------------

# tcommit message [author-name author-email committer-name committer-email]
tcommit() {
    GIT_AUTHOR_NAME="${2:-$id_ok_name}" GIT_AUTHOR_EMAIL="${3:-$id_ok_email}" \
        GIT_COMMITTER_NAME="${4:-$id_ok_name}" GIT_COMMITTER_EMAIL="${5:-$id_ok_email}" \
        git -C "$r" commit -q --allow-empty -m "$1"
}

# commit_all message [identity...]: stage everything and commit.
commit_all() {
    git -C "$r" add -A && tcommit "$@"
}

build_template() {
    r="${guard_work}/template"
    mkdir -p "$r/docs/decisions" "$r/.github/ISSUE_TEMPLATE" "$r/src" "$r/scripts"
    git -C "$r" init -q -b main || return 1
    git -C "$r" config user.name "$id_ok_name"
    git -C "$r" config user.email "$id_ok_email"
    cp "${guard_repo}/LICENSE" "$r/LICENSE"
    printf '# Fixture\n\nSee the [guide](docs/guide.md#section-one) and ![logo](docs/logo.svg).\n' > "$r/README.md"
    printf '# Guide\n\n## Section One\n\nText.\n' > "$r/docs/guide.md"
    printf '<svg xmlns="http://www.w3.org/2000/svg"/>\n' > "$r/docs/logo.svg"
    printf 'Quality gates.\n' > "$r/docs/quality-gates.md"
    printf 'Decisions.\n' > "$r/docs/decisions/README.md"
    local f
    for f in NOTICE CONTRIBUTING.md CODE_OF_CONDUCT.md SECURITY.md CHANGELOG.md \
        .github/PULL_REQUEST_TEMPLATE.md .github/ISSUE_TEMPLATE/config.yml; do
        printf 'Placeholder text for %s.\n' "$f" > "$r/$f"
    done
    printf '#!/usr/bin/env bash\n# SPDX-License-Identifier: Apache-2.0\nexit 0\n' > "$r/scripts/tool.sh"
    printf '# SPDX-License-Identifier: Apache-2.0\nVALUE = 1\n' > "$r/src/mod.py"
    printf '.local/\n' > "$r/.gitignore"
    commit_all 'chore: initial fixture'
}

# fresh: copy the template to a new repository and set $r.
fresh() {
    r="$(mktemp -d "${guard_work}/repo.XXXXXX")" || return 1
    cp -a "${guard_work}/template/." "$r/"
}

# restore: back to the committed state, caches and untracked files included.
restore() {
    git -C "$r" reset -q --hard HEAD && git -C "$r" clean -fdxq
}

terms_file="${guard_work}/terms.txt"
write_terms() {
    printf '# fake list for the guard test\n\n[terms]\n%s\n%s\n\n[tools]\n%s\n' "$term_a" "$term_b" "$tool_a" > "$terms_file"
}

# audit args...: run the script against $r with the fake list. Sets $out and $rc.
audit() {
    out="$(cd "$guard_work" && "${guard_env[@]}" bash "$audit_script" --repo "$r" --terms "$terms_file" "$@" 2>&1)"
    rc=$?
}

# expect_fail check description [secret...]: the last audit must exit 1, name the
# check and print none of the secrets.
expect_fail() {
    local check="$1" desc="$2" secret
    shift 2
    assert_rc_eq "$rc" 1 "${desc}: exits 1"
    assert_line "$out" "[FAIL] ${check}" "${desc}: names ${check}"
    for secret in "$@"; do
        assert_lacks "$out" "$secret" "${desc}: output lacks the secret"
    done
}

expect_clean() {
    assert_rc_zero "$rc" "$1: exits 0"
    assert_has "$out" "prepublish_audit: PASS" "$1: verdict PASS"
}

expect_incomplete() {
    assert_rc_eq "$rc" 2 "$1: exits 2"
    assert_has "$out" "INCOMPLETE" "$1: says INCOMPLETE"
    assert_lacks "$out" "prepublish_audit: PASS" "$1: never says PASS"
}

build_template || { printf 'cannot build the fixture\n' >&2; exit 2; }
write_terms
checks=(secrets forbidden-terms ai-tools terms-list-private identity license-headers links required-files)

# ---------------------------------------------------------------------------
# Clean repository, positive control.
# ---------------------------------------------------------------------------
fresh
audit
expect_clean "clean repository"
for check in "${checks[@]}"; do
    assert_line "$out" "[PASS] ${check}" "clean repository: [PASS] ${check}"
done
if [[ "$out" =~ read\ ([0-9]+)\ commit\(s\),\ ([0-9]+)\ blob\(s\),\ ([0-9]+)\ message\(s\) ]] \
    && [[ "${BASH_REMATCH[1]}" -ge 1 && "${BASH_REMATCH[2]}" -ge 1 && "${BASH_REMATCH[3]}" -ge 1 ]]; then
    guard_ok "clean repository: the audit reports at least one commit, blob and message read"
else
    guard_not_ok "clean repository: the audit reports at least one commit, blob and message read" "output: ${out:0:400}"
fi
audit --only links
assert_has "$out" "[PASS] links" "--only links: runs that check"
assert_lacks "$out" "[PASS] secrets" "--only links: skips the others"

# ---------------------------------------------------------------------------
# secrets: every blob in history, not only the current tree.
# ---------------------------------------------------------------------------
key="$(fake_aws_key)"
fresh
printf 'key=%s\n' "$key" > "$r/old.txt"
commit_all 'feat: add a file'
git -C "$r" rm -q old.txt && tcommit 'fix: remove the file'
audit --only secrets
expect_fail secrets "secret only in a deleted old commit" "$key"
assert_has "$out" "old.txt:1" "secret in old commit: names the path and line"
assert_has "$out" "aws-access-key-id" "secret in old commit: names the rule"
fresh
audit --only secrets
expect_clean "secret scenario, clean copy"

fresh
printf '%s\n' "$(fake_github_token)" > "$r/untracked.txt"
audit --only secrets
expect_fail secrets "secret in an untracked, unignored working-tree file" "$(fake_github_token)"
restore
audit --only secrets
expect_clean "secret in working tree, restored"

fresh
tcommit "chore: note $(fake_github_token)"
audit --only secrets
expect_fail secrets "secret in a commit message" "$(fake_github_token)"

# ---------------------------------------------------------------------------
# forbidden-terms and ai-tools: [terms] vs [tools], every place a term can hide.
# ---------------------------------------------------------------------------
for spec in "forbidden-terms|${term_a}|ai-tools" "ai-tools|${tool_a}|forbidden-terms"; do
    IFS='|' read -r check term other <<< "$spec"
    upper="${term^^}"

    fresh
    printf 'hello %s world\n' "$upper" > "$r/notes.txt"
    audit --only "$check"
    expect_fail "$check" "${check}: term in a tracked file (case-insensitive)" "$term" "$upper"
    assert_has "$out" "notes.txt line 1" "${check}: names path and line"
    audit --only "$other"
    assert_lacks "$out" "[FAIL] ${other}" "${check}: the other section stays quiet"

    fresh
    printf 'x\n%s\n' "$term" > "$r/gone.txt"
    commit_all 'feat: add'
    git -C "$r" rm -q gone.txt && tcommit 'fix: drop'
    audit --only "$check"
    expect_fail "$check" "${check}: term only in a deleted file" "$term"

    fresh
    tcommit "chore: mention ${term} here"
    audit --only "$check"
    expect_fail "$check" "${check}: term in an old commit message" "$term"
    tcommit 'chore: later clean commit'
    audit --only "$check"
    expect_fail "$check" "${check}: term in a message stays found after later commits" "$term"

    fresh
    tcommit 'chore: author case' "Person ${term}" "$id_ok_email"
    audit --only "$check"
    expect_fail "$check" "${check}: term in an author name" "$term"

    fresh
    git -C "$r" tag "release-${term}"
    audit --only "$check"
    expect_fail "$check" "${check}: term in a tag name" "$term"

    fresh
    git -C "$r" branch "topic-${term}"
    audit --only "$check"
    expect_fail "$check" "${check}: term in a branch name" "$term"

    fresh
    GIT_COMMITTER_NAME="$id_ok_name" GIT_COMMITTER_EMAIL="$id_ok_email" \
        git -C "$r" tag -a v1 -m "annotation with ${term}"
    audit --only "$check"
    expect_fail "$check" "${check}: term in a tag annotation" "$term"
    git -C "$r" tag -d v1 > /dev/null
    git -C "$r" gc -q --prune=now 2> /dev/null
    audit --only "$check"
    expect_clean "${check}: tag removed, restored"

    fresh
    printf 'prefix\0%s\0suffix\n' "$term" > "$r/blob.bin"
    audit --only "$check"
    expect_fail "$check" "${check}: term inside a binary file" "$term"

    fresh
    mkdir -p "$r/dir"
    printf 'plain\n' > "$r/dir/${term} file.txt"
    audit --only "$check"
    expect_fail "$check" "${check}: term in a file name" "$term"
    assert_lacks "$out" "file.txt" "${check}: a matching file name is not printed"
done

# A file name with a space, a quote and a newline must not break the audit.
fresh
oddname=$'odd name "quoted"\nsecond line.txt'
printf 'plain text\n' > "$r/$oddname"
commit_all 'chore: odd file name'
audit
expect_clean "file name with space, quote and newline"

fresh
printf 'x\n%s\n' "$key" > "$r/$oddname"
commit_all 'chore: odd file name with a secret'
audit --only secrets
expect_fail secrets "secret in a file whose name holds a newline" "$key"

# A term is a fixed string, never a regex. A blank line is not a term.
printf '[terms]\na.c\n\n   \n[tools]\nz(y)*w\n' > "$terms_file"
fresh
printf 'abc\naac\nzw\nzyyw\n' > "$r/regexish.txt"
audit
expect_clean "regex-special terms do not match as patterns, blank lines are no terms"
printf 'a.c\nz(y)*w\n' > "$r/regexish.txt"
audit --only forbidden-terms
expect_fail forbidden-terms "the literal text of a regex-special term"
audit --only ai-tools
expect_fail ai-tools "the literal text of a regex-special tool name"
write_terms

# ---------------------------------------------------------------------------
# terms-list-private
# ---------------------------------------------------------------------------
fresh
cp "$terms_file" "$r/forbidden.txt"
out="$(cd "$guard_work" && "${guard_env[@]}" bash "$audit_script" --repo "$r" --terms "$r/forbidden.txt" --only terms-list-private 2>&1)"; rc=$?
expect_fail terms-list-private "list inside the work tree and not ignored"
git -C "$r" add forbidden.txt
out="$(cd "$guard_work" && "${guard_env[@]}" bash "$audit_script" --repo "$r" --terms "$r/forbidden.txt" --only terms-list-private 2>&1)"; rc=$?
expect_fail terms-list-private "tracked list"
git -C "$r" reset -q
printf 'forbidden.txt\n' >> "$r/.gitignore"
out="$(cd "$guard_work" && "${guard_env[@]}" bash "$audit_script" --repo "$r" --terms "$r/forbidden.txt" --only terms-list-private 2>&1)"; rc=$?
expect_clean "list inside the work tree and ignored"

fresh
cp "$terms_file" "$r/forbidden.txt"
commit_all 'chore: oops, commit the list'
git -C "$r" rm -q forbidden.txt && tcommit 'fix: remove the list'
printf 'forbidden.txt\n' >> "$r/.gitignore"
cp "$terms_file" "$r/forbidden.txt"
out="$(cd "$guard_work" && "${guard_env[@]}" bash "$audit_script" --repo "$r" --terms "$r/forbidden.txt" --only terms-list-private 2>&1)"; rc=$?
expect_fail terms-list-private "list path found in history"

fresh
audit --only terms-list-private
expect_clean "list outside the work tree"

# ---------------------------------------------------------------------------
# identity
# ---------------------------------------------------------------------------
fresh
tcommit 'chore: personal author' "$id_ok_name" 'someone@mailbox.test'
audit --only identity
expect_fail identity "author email at a personal-looking address" 'someone@mailbox.test'

fresh
tcommit 'chore: bad committer' "$id_ok_name" "$id_ok_email" "$id_ok_name" 'someone@mailbox.test'
audit --only identity
expect_fail identity "committer email that is not a no-reply address" 'someone@mailbox.test'

fresh
tcommit 'chore: github committer' "$id_ok_name" "$id_ok_email" 'GitHub' 'noreply@github.com'
audit --only identity
expect_clean "committer noreply@github.com is allowed"

fresh
tcommit 'chore: github author' 'GitHub' 'noreply@github.com'
audit --only identity
expect_fail identity "noreply@github.com as an author"

fresh
tcommit "$(printf 'chore: trailer\n\nCo-authored-by: Pal <pal@mailbox.test>\n')"
audit --only identity
expect_fail identity "bad email in a commit message trailer" 'pal@mailbox.test'

fresh
tcommit "$(printf 'chore: good trailer\n\nCo-authored-by: Pal <777+pal@users.noreply.github.com>\n')"
audit --only identity
expect_clean "no-reply email in a trailer"

fresh
git -C "$r" config user.email 'someone@mailbox.test'
audit --only identity
expect_fail identity "current git config user.email" 'someone@mailbox.test'
git -C "$r" config user.email "$id_ok_email"
audit --only identity
expect_clean "git config user.email restored"

fresh
GIT_COMMITTER_NAME="$id_ok_name" GIT_COMMITTER_EMAIL='someone@mailbox.test' git -C "$r" tag -a v1 -m 'release'
audit --only identity
expect_fail identity "tagger email in an annotated tag" 'someone@mailbox.test'

fresh
printf 'Write to team@example.com, ops@example.org or a@b.test, c@d.invalid, e@f.example.\n' > "$r/contact.md"
commit_all 'docs: contact'
audit --only identity
expect_clean "reserved-domain addresses in Markdown"
# Built from fragments so that no tracked file holds a real-looking address.
real_looking="someone@mailbox"".com"
printf 'Write to %s.\n' "$real_looking" > "$r/contact.md"
audit --only identity
expect_fail identity "an address at a real-looking domain in tracked text" "$real_looking"
restore
audit --only identity
expect_clean "tracked text restored"

# ---------------------------------------------------------------------------
# license-headers
# ---------------------------------------------------------------------------
fresh
printf 'VALUE = 1\n' > "$r/src/mod.py"
audit --only license-headers
expect_fail license-headers "a .py file without the SPDX line"
assert_has "$out" "src/mod.py" "stripped .py header: names the file"
restore
audit --only license-headers
expect_clean "header restored"

fresh
printf '#!/usr/bin/env bash\nexit 0\n' > "$r/scripts/tool.sh"
audit --only license-headers
expect_fail license-headers "a .sh file without the SPDX line"

fresh
printf '#!/usr/bin/env bash\n\n\n\n\n# SPDX-License-Identifier: Apache-2.0\n' > "$r/scripts/tool.sh"
audit --only license-headers
expect_fail license-headers "the SPDX line beyond line five"

fresh
printf 'x' >> "$r/LICENSE"
audit --only license-headers
expect_fail license-headers "LICENSE with one changed byte"
restore
rm -f "$r/NOTICE"
audit --only license-headers
expect_fail license-headers "NOTICE missing"
restore
audit --only license-headers
expect_clean "license files restored"

# ---------------------------------------------------------------------------
# links
# ---------------------------------------------------------------------------
fresh
rm -f "$r/docs/guide.md"
audit --only links
expect_fail links "link to a deleted target"
assert_has "$out" "README.md" "deleted target: names the file holding the link"
restore
printf '# Guide\n\n## Other\n' > "$r/docs/guide.md"
audit --only links
expect_fail links "fragment that matches no heading"
restore
printf '<img srcset="docs/missing.png 2x, docs/logo.svg 1x">\n' >> "$r/README.md"
audit --only links
expect_fail links "broken srcset target"
restore
printf '<img src="docs/missing.png">\n' >> "$r/README.md"
audit --only links
expect_fail links "broken src target"
restore
printf '[web](https://example.com/nope) [mail](mailto:a@example.com)\n\n```\n[code](gone.md)\n```\n\nInline `[x](gone.md)` stays quiet.\n' >> "$r/README.md"
audit --only links
expect_clean "remote links and code spans are skipped"
printf '# Heading: With *Marks* & Dots.\n\n[self](#heading-with-marks--dots) [dup](#section-one-1)\n\n## Section One\n\n## Section One\n' > "$r/docs/guide.md"
audit --only links
expect_clean "GitHub slug rules, duplicate headings get a numeric suffix"
restore
audit --only links
expect_clean "links restored"

# ---------------------------------------------------------------------------
# required-files
# ---------------------------------------------------------------------------
fresh
rm -f "$r/SECURITY.md"
audit --only required-files
expect_fail required-files "SECURITY.md deleted"
assert_has "$out" "SECURITY.md" "required-files: names the missing file"
restore
: > "$r/CHANGELOG.md"
audit --only required-files
expect_fail required-files "an empty required file"
restore
audit --only required-files
expect_clean "required files restored"

# ---------------------------------------------------------------------------
# Fail closed: a check that cannot run is exit 2, never a pass.
# ---------------------------------------------------------------------------
fresh
default_out="$(cd "$guard_work" && "${guard_env[@]}" bash "$audit_script" --repo "$r" 2>&1)"; rc=$?
out="$default_out"
expect_incomplete "no list at the default path"

audit --terms "${guard_work}/absent.txt"
expect_incomplete "--terms names a missing file"
out="$(cd "$guard_work" && "${guard_env[@]}" APTS_FORBIDDEN_TERMS="${guard_work}/absent.txt" bash "$audit_script" --repo "$r" 2>&1)"; rc=$?
expect_incomplete "APTS_FORBIDDEN_TERMS names a missing file"

for bad in \
    '' \
    '# only a comment' \
    $'[terms]\nfoo-bar\n[tools]\n' \
    $'[terms]\n[tools]\nfoo-bar' \
    $'[terms]\nfoo-bar' \
    $'[tools]\nfoo-bar' \
    $'[terms]\nab\n[tools]\nfoo-bar' \
    $'[terms]\nfoo-bar\n[tools]\nx' \
    $'foo-bar\n[terms]\nfoo-bar\n[tools]\nfoo-bar' \
    $'[terms]\nfoo-bar\n[tools]\nfoo-bar\n[other]\nfoo-bar'; do
    printf '%s\n' "$bad" > "$terms_file"
    audit --only forbidden-terms
    expect_incomplete "malformed list ${bad//$'\n'/ | }"
done
: > "$terms_file"
audit
expect_incomplete "empty list file"
write_terms

audit --only secrets
assert_rc_zero "$rc" "a list is not needed for --only secrets"

audit --only bogus
assert_rc_eq "$rc" 2 "unknown --only name: exits 2"
assert_lacks "$out" "prepublish_audit: PASS" "unknown --only name: never PASS"
audit --bogus
assert_rc_eq "$rc" 2 "unknown option: exits 2"
audit --only
assert_rc_eq "$rc" 2 "--only without a value: exits 2"

out="$(cd "$guard_work" && "${guard_env[@]}" bash "$audit_script" --repo "${guard_work}/not-a-repo" 2>&1)"; rc=$?
expect_incomplete "directory that is not a repository"

empty="${guard_work}/empty"
mkdir -p "$empty"
git -C "$empty" init -q -b main
out="$(cd "$guard_work" && "${guard_env[@]}" bash "$audit_script" --repo "$empty" --terms "$terms_file" --only secrets 2>&1)"; rc=$?
expect_incomplete "repository with no commit (nothing read)"

shallow="${guard_work}/shallow"
git clone -q --depth 1 "file://${r}" "$shallow" 2>/dev/null
tcommit 'chore: second' && git -C "$r" commit -q --allow-empty -m 'chore: third'
rm -rf "$shallow"
git clone -q --depth 1 "file://${r}" "$shallow" 2>/dev/null
out="$(cd "$guard_work" && "${guard_env[@]}" bash "$audit_script" --repo "$shallow" --terms "$terms_file" 2>&1)"; rc=$?
expect_incomplete "shallow clone"
assert_has "$out" "shallow" "shallow clone: says why"
out="$(cd "$guard_work" && "${guard_env[@]}" bash "$audit_script" --repo "$shallow" --terms "$terms_file" --only secrets 2>&1)"; rc=$?
expect_incomplete "shallow clone, --only secrets"

# An unreadable object is exit 2: remove a blob from the object store.
fresh
blob="$(git -C "$r" rev-parse HEAD:src/mod.py)"
rm -f "$r/.git/objects/${blob:0:2}/${blob:2}"
audit
assert_rc_eq "$rc" 2 "missing object in the store: exits 2"
assert_lacks "$out" "prepublish_audit: PASS" "missing object: never PASS"

# FAIL outranks INCOMPLETE.
fresh
printf '%s\n' "$(fake_github_token)" > "$r/leak.txt"
audit --terms "${guard_work}/absent.txt"
assert_rc_eq "$rc" 1 "a finding and an incomplete check: exits 1"
assert_has "$out" "prepublish_audit: FAIL" "a finding and an incomplete check: verdict FAIL"

# An ambient GIT_DIR must not redirect the audit to another repository.
fresh
out="$(cd "$guard_work" && GIT_DIR="${guard_repo}/.git" "${guard_env[@]}" bash "$audit_script" --repo "$r" --terms "$terms_file" 2>&1)"; rc=$?
expect_clean "ambient GIT_DIR is ignored"

guard_done
