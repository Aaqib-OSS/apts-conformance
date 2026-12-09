#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Guard test for scripts/check_dco.sh: every commit in BASE..HEAD must carry a
# Signed-off-by trailer from its author, and a range the script cannot read is
# refused instead of passed.
#
# The `dco` job in .github/workflows/ci.yml runs the script over every pull request,
# so the script decides whether a commit without a Developer Certificate of Origin
# sign-off can reach main while the job reports green. A check that reads only the tip
# commit, matches the words anywhere in the message, or passes an empty range would let
# one through. Each case below builds a throwaway repository with known commits, and no
# case touches the network.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 2
source ../../scripts/lib/guard_lib.sh

check="$guard_repo/scripts/check_dco.sh"
if [[ ! -f "$check" ]]; then
    printf 'dco guard: %s is missing\n' "$check" >&2
    exit 1
fi

export GIT_AUTHOR_NAME='Ada Author' GIT_AUTHOR_EMAIL='ada@example.org'
export GIT_COMMITTER_NAME='Ada Author' GIT_COMMITTER_EMAIL='ada@example.org'
SOB='Signed-off-by: Ada Author <ada@example.org>'

# repo_new: a fresh repository with one commit on main. Sets $r.
repo_new() {
    r="$(mktemp -d "${guard_work}/repo.XXXXXX")" || exit 2
    git init -q -b main "$r"
    git -C "$r" commit -q --allow-empty -m 'base'
}

# commit MESSAGE [ENV...]: an empty commit in $r with MESSAGE, under extra environment.
commit() {
    local message="$1"
    shift
    env "$@" git -C "$r" commit -q --allow-empty -m "$message"
}

# expect BASE HEAD WANT NEEDLE LABEL: run the check in $r. WANT is "pass" or "fail".
# The exit status must agree, and NEEDLE (a fixed string) must appear in the output.
expect() {
    local base="$1" head="$2" want="$3" needle="$4" label="$5"
    out="$(cd "$r" && bash "$check" "$base" "$head" 2>&1)"
    rc=$?
    if [[ "$want" == pass ]]; then
        assert_rc_zero "$rc" "$label: exits 0"
    else
        assert_rc_eq "$rc" 1 "$label: exits 1"
    fi
    assert_has "$out" "$needle" "$label: output names the cause"
}

# ---- a signed commit passes, and the report counts what it read -----------------------

repo_new
commit "feat: one"$'\n\n'"$SOB"
expect main~1 main pass 'dco: 1 commit in ' 'one signed commit'

repo_new
commit "feat: one"$'\n\n'"$SOB"
commit "feat: two"$'\n\n'"$SOB"
commit "feat: three"$'\n\n'"$SOB"
expect main~3 main pass 'dco: 3 commits in ' 'three signed commits'

# ---- a commit without a sign-off fails and is named by its short hash and subject -----

repo_new
commit 'feat: unsigned'
sha="$(git -C "$r" rev-parse --short HEAD)"
expect main~1 main fail "$sha feat: unsigned" 'one unsigned commit'
assert_has "$out" 'no Signed-off-by trailer from <ada@example.org>' 'one unsigned commit: says whose sign-off is missing'
assert_has "$out" '1 of 1 commits' 'one unsigned commit: counts the commits it read'
assert_has "$out" 'git rebase --signoff' 'one unsigned commit: prints the command that fixes it'

# ---- every commit is read, not only the tip -------------------------------------------

repo_new
commit 'feat: unsigned and older'
older="$(git -C "$r" rev-parse --short HEAD)"
commit "feat: signed tip"$'\n\n'"$SOB"
expect main~2 main fail "$older" 'an unsigned commit below a signed tip'
assert_has "$out" '1 of 2 commits' 'an unsigned commit below a signed tip: counts both commits'

# ---- the sign-off must name the author ------------------------------------------------

repo_new
commit $'feat: signed by someone else\n\nSigned-off-by: Bo Other <bo@example.org>'
expect main~1 main fail 'bo@example.org' 'a sign-off from another address'

# The address compares without regard to case, as mail systems do. The name may differ.
repo_new
commit $'feat: case\n\nSigned-off-by: Ada Author <Ada@Example.ORG>'
expect main~1 main pass 'dco: 1 commit in ' 'a sign-off that differs only in case'

# The same holds when the author's own address is the one in capitals.
repo_new
commit $'feat: author case\n\nSigned-off-by: Ada Author <ada@example.org>' \
    GIT_AUTHOR_EMAIL='Ada@Example.ORG'
expect main~1 main pass 'dco: 1 commit in ' 'an author address in capitals and a sign-off in lower case'

repo_new
commit $'feat: name\n\nSigned-off-by: A. Author <ada@example.org>'
expect main~1 main pass 'dco: 1 commit in ' 'a sign-off with another spelling of the name'

# A second sign-off (a co-author's) does not displace the author's.
repo_new
commit $'feat: pair\n\nSigned-off-by: Bo Other <bo@example.org>\nSigned-off-by: Ada Author <ada@example.org>'
expect main~1 main pass 'dco: 1 commit in ' 'two sign-offs, the author second'

# A Co-authored-by trailer is not a sign-off.
repo_new
commit $'feat: co-author\n\nCo-authored-by: Ada Author <ada@example.org>'
expect main~1 main fail 'no Signed-off-by' 'a Co-authored-by trailer'

# GitHub noreply addresses work like any other.
repo_new
noreply='1234+ada@users.noreply.github.com'
commit $'feat: noreply\n\nSigned-off-by: Ada Author <'"$noreply"'>' \
    GIT_AUTHOR_EMAIL="$noreply" GIT_COMMITTER_EMAIL="$noreply"
expect main~1 main pass 'dco: 1 commit in ' 'a noreply address as both author and sign-off'

# ---- only a trailer counts, not the words somewhere in the body -----------------------

repo_new
commit "feat: quoted"$'\n\n'"The old check wanted $SOB on its own line."
expect main~1 main fail 'no Signed-off-by' 'a sign-off quoted mid-sentence'

repo_new
commit "feat: early"$'\n\n'"$SOB"$'\n\nA later paragraph closes the message.'
expect main~1 main fail 'no Signed-off-by' 'a sign-off above a later paragraph'

# ---- merge commits are skipped, and the commits they bring in are not -----------------

repo_new
git -C "$r" checkout -q -b side
commit "feat: side"$'\n\n'"$SOB"
git -C "$r" checkout -q main
commit "feat: main"$'\n\n'"$SOB"
git -C "$r" merge -q --no-ff --no-edit -m 'Merge branch side' side
expect main~1 main pass 'dco: 1 commit in ' 'an unsigned merge commit over signed work'

repo_new
git -C "$r" checkout -q -b side
commit 'feat: side, unsigned'
git -C "$r" checkout -q main
commit "feat: main"$'\n\n'"$SOB"
git -C "$r" merge -q --no-ff --no-edit -m 'Merge branch side' side
expect main~2 main fail 'feat: side, unsigned' 'an unsigned commit that arrived through a merge'

# ---- Dependabot signs off under another address than it authors with ------------------

bot=(GIT_AUTHOR_NAME='dependabot[bot]'
    GIT_AUTHOR_EMAIL='49699333+dependabot[bot]@users.noreply.github.com')
repo_new
commit $'chore(deps): bump x\n\nSigned-off-by: dependabot[bot] <support@github.com>' "${bot[@]}"
expect main~1 main pass 'dco: 1 commit in ' 'a Dependabot commit'

# The exception covers that one pairing, not any address for the bot.
repo_new
commit $'chore(deps): bump x\n\nSigned-off-by: Bo Other <bo@example.org>' "${bot[@]}"
expect main~1 main fail 'bo@example.org' 'a Dependabot commit signed off by someone else'

# Nor does the support address sign off for anybody else.
repo_new
commit $'feat: x\n\nSigned-off-by: dependabot[bot] <support@github.com>'
expect main~1 main fail 'support@github.com' 'the Dependabot sign-off on a human commit'

# ---- a range the check cannot read is refused, never passed ---------------------------

repo_new
expect main main fail 'nothing was checked' 'an empty range'
expect main~1 main fail 'cannot resolve' 'a base that does not exist'
expect main no-such-ref fail 'cannot resolve' 'a head that does not exist'

# side..main holds the merge commit and nothing else.
repo_new
git -C "$r" checkout -q -b side
commit "feat: side"$'\n\n'"$SOB"
git -C "$r" checkout -q main
git -C "$r" merge -q --no-ff --no-edit -m 'Merge branch side' side
expect side main fail 'nothing was checked' 'a range of merge commits only'

# A shallow clone that lacks the base cannot resolve it, so it cannot pass.
repo_new
commit "feat: one"$'\n\n'"$SOB"
base="$(git -C "$r" rev-parse main~1)"
shallow="$(mktemp -d "${guard_work}/shallow.XXXXXX")"
git clone -q --depth 1 "file://$r" "$shallow" 2>/dev/null
out="$(cd "$shallow" && bash "$check" "$base" HEAD 2>&1)"
rc=$?
assert_rc_eq "$rc" 1 'a shallow clone without the base: exits 1'
assert_has "$out" 'cannot resolve' 'a shallow clone without the base: says it could not read the range'

# ---- the arguments ---------------------------------------------------------------------

out="$(cd "$guard_work" && bash "$check" 2>&1)"
rc=$?
assert_rc_eq "$rc" 2 'no arguments: exits 2'
assert_has "$out" 'usage' 'no arguments: prints a usage line'

out="$(cd "$guard_work" && bash "$check" a b c 2>&1)"
rc=$?
assert_rc_eq "$rc" 2 'three arguments: exits 2'

guard_done
