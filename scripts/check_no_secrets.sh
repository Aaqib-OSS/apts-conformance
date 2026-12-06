#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# check_no_secrets.sh: refuse to record a credential.
#
# A key that reaches a commit stays in the history whether or not the commit is
# pushed. This scan runs before the commit object exists, needs no network and
# does not care whether the key is still live.
#
# Usage:
#   check_no_secrets.sh --staged   scan the staged blobs (what `git commit` records)
#   check_no_secrets.sh --all      scan every tracked file in the working tree
#
# Exit status: 0 clean, 1 finding, 2 the scan could not run (bad usage, no git,
# unreadable file, malformed allowlist). Status 2 is never a pass.
#
# Output names the pattern and file:line of each finding. It never prints the
# matched text.
#
# Deliberate fixtures go in scripts/secrets-allowlist.txt, one `path-glob:pattern`
# entry per line (pattern is a name from the table below, or `*`).
set -uo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
allowlist_file="${script_dir}/secrets-allowlist.txt"

# name<TAB>PCRE. Names are what the report and the allowlist use.
PATTERNS=(
    $'aws-access-key-id\t(?<![A-Za-z0-9])(AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])'
    $'github-token\t(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{36,}'
    $'github-fine-grained-token\t(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{50,}'
    $'private-key-block\t-----BEGIN [A-Z ]*PRIVATE KEY( BLOCK)?-----'
    $'slack-token\t(?<![A-Za-z0-9])xox[abprs]-[A-Za-z0-9-]{20,}'
    $'google-api-key\t(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])'
    $'generic-credential-assignment\t(?i)(api[_-]?key|apikey|secret|token|passw(or)?d|private[_-]?key|access[_-]?key|credential)[A-Za-z0-9_.-]*["\']?\\s*(:=|=>|=|:)\\s*["\'](?=[A-Za-z0-9+/_=.-]*[0-9])(?=[A-Za-z0-9+/_=.-]*[A-Za-z])[A-Za-z0-9+/_=.-]{20,}["\']'
)

work=""
cleanup() {
    [[ -n "$work" && -d "$work" ]] && rm -rf "$work"
}
trap cleanup EXIT

die() {
    printf 'check_no_secrets: cannot run: %s\n' "$1" >&2
    exit 2
}

usage() {
    printf 'usage: check_no_secrets.sh --staged | --all\n' >&2
    exit 2
}

# Allowlist entries are validated up front: a malformed line is an error, so a
# typo cannot silently widen or drop an exemption.
allow_regexes=()
allow_names=()

# Turns a path glob into an anchored regex: * matches any run of characters
# (slashes included), ? matches one, everything else matches itself.
glob_to_regex() {
    local glob="$1" out="" ch i
    for ((i = 0; i < ${#glob}; i++)); do
        ch="${glob:i:1}"
        case "$ch" in
            '*') out+='.*' ;;
            '?') out+='.' ;;
            [A-Za-z0-9_/-]) out+="$ch" ;;
            *) out+="\\${ch}" ;;
        esac
    done
    printf '^%s$' "$out"
}
load_allowlist() {
    [[ -f "$allowlist_file" ]] || return 0
    local line lineno=0 glob name known entry_name
    while IFS= read -r line || [[ -n "$line" ]]; do
        lineno=$((lineno + 1))
        line="${line%$'\r'}"
        [[ -z "${line//[[:space:]]/}" || "$line" =~ ^[[:space:]]*# ]] && continue
        [[ "$line" == *:* ]] || die "allowlist line ${lineno}: expected path-glob:pattern"
        glob="${line%:*}"
        name="${line##*:}"
        [[ -n "$glob" && "$glob" != *[[:space:]]* ]] || die "allowlist line ${lineno}: bad path glob"
        [[ "$glob" != '*' && "$glob" != '**' ]] || die "allowlist line ${lineno}: a bare wildcard path exempts every file"
        known=0
        if [[ "$name" == '*' ]]; then
            known=1
        else
            for entry in "${PATTERNS[@]}"; do
                entry_name="${entry%%$'\t'*}"
                [[ "$entry_name" == "$name" ]] && known=1
            done
        fi
        [[ "$known" == 1 ]] || die "allowlist line ${lineno}: unknown pattern name '${name}'"
        allow_regexes+=("$(glob_to_regex "$glob")")
        allow_names+=("$name")
    done < "$allowlist_file"
}

is_allowed() {
    local path="$1" name="$2" i
    for i in "${!allow_regexes[@]}"; do
        if [[ "$path" =~ ${allow_regexes[$i]} ]]; then
            [[ "${allow_names[$i]}" == '*' || "${allow_names[$i]}" == "$name" ]] && return 0
        fi
    done
    return 1
}

# Prints the line numbers where the regex matches. Returns grep's own status:
# 0 match, 1 none, 2 error. The match text goes no further than the pipe.
grep_lines() {
    LC_ALL=C grep -naP -e "$1" -- "$2" | cut -d: -f1
    return "${PIPESTATUS[0]}"
}

findings=0
scanned=0

scan_file() {
    local label="$1" file="$2" entry name regex lines rc line
    scanned=$((scanned + 1))
    for entry in "${PATTERNS[@]}"; do
        name="${entry%%$'\t'*}"
        regex="${entry#*$'\t'}"
        lines="$(grep_lines "$regex" "$file")"
        rc=$?
        case "$rc" in
            0) ;;
            1) continue ;;
            *) die "grep failed (status ${rc}) on ${label} for pattern ${name}" ;;
        esac
        is_allowed "$label" "$name" && continue
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue
            printf 'check_no_secrets: %s at %s:%s\n' "$name" "$label" "$line" >&2
            findings=$((findings + 1))
        done <<< "$lines"
    done
}

[[ $# -eq 1 ]] || usage
mode="$1"
[[ "$mode" == "--staged" || "$mode" == "--all" ]] || usage

printf 'x\n' | LC_ALL=C grep -qP 'x' 2>/dev/null || die "grep -P (PCRE) is not available"
command -v git >/dev/null 2>&1 || die "git not found"
toplevel="$(git rev-parse --show-toplevel 2>/dev/null)" || die "not inside a git work tree"
cd "$toplevel" || die "cannot enter ${toplevel}"
work="$(mktemp -d)" || die "mktemp failed"
load_allowlist

paths=()
if [[ "$mode" == "--staged" ]]; then
    list="$work/paths"
    git diff --cached --name-only -z --diff-filter=ACMR > "$list" || die "git could not list staged files"
    mapfile -d '' -t paths < "$list"
    for path in "${paths[@]}"; do
        blob="$work/blob"
        git show ":${path}" > "$blob" 2>/dev/null || die "git could not read the staged bytes of ${path}"
        scan_file "$path" "$blob"
    done
    printf 'check_no_secrets: scanned %d staged file(s)\n' "$scanned"
else
    list="$work/paths"
    git ls-files -z > "$list" || die "git could not list tracked files"
    mapfile -d '' -t paths < "$list"
    [[ ${#paths[@]} -gt 0 ]] || die "no tracked files to scan"
    for path in "${paths[@]}"; do
        [[ -f "$path" && ! -L "$path" ]] || continue
        scan_file "$path" "$path"
    done
    [[ "$scanned" -gt 0 ]] || die "no readable tracked files to scan"
    printf 'check_no_secrets: scanned %d tracked file(s)\n' "$scanned"
fi

if [[ "$findings" -gt 0 ]]; then
    printf 'check_no_secrets: FAIL, %d finding(s). Remove the value; if it was real, rotate it.\n' "$findings" >&2
    printf 'check_no_secrets: a deliberate fixture belongs in scripts/secrets-allowlist.txt\n' >&2
    exit 1
fi
printf 'check_no_secrets: OK\n'
