#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# verify_action_pins.sh: every `uses:` line in the GitHub workflows must pin an
# immutable reference.
#
#   owner/repo[/path]@<40 lowercase hex>   a commit SHA (a trailing "# tag" comment is fine)
#   docker://image@sha256:<64 hex>         an image digest
#   ./local/path                           a local action (exempt)
#
# Tags and branches move. A SHA does not.
#
# Usage: verify_action_pins.sh [repo-root]
#
# Scans .github/workflows/*.yml, *.yaml and .github/actions/**/action.yml. Exit
# status: 0 every reference is pinned, 1 a violation or a vacuous scan (no files,
# or no `uses:` line at all).
set -uo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="${1:-${script_dir}/..}"
cd "$root" || { printf 'verify_action_pins: cannot enter %s\n' "$root" >&2; exit 1; }

shopt -s nullglob globstar
files=(.github/workflows/*.yml .github/workflows/*.yaml .github/actions/**/action.yml .github/actions/**/action.yaml)
shopt -u globstar

if [[ ${#files[@]} -eq 0 ]]; then
    printf 'verify_action_pins: FAIL, no workflow files under .github/workflows\n' >&2
    exit 1
fi

violations=0
checked=0
local_refs=0

for file in "${files[@]}"; do
    lineno=0
    while IFS= read -r line || [[ -n "$line" ]]; do
        lineno=$((lineno + 1))
        line="${line%$'\r'}"
        trimmed="${line#"${line%%[![:space:]]*}"}"
        [[ "$trimmed" == '#'* ]] && continue
        [[ "$trimmed" =~ ^(-[[:space:]]+)?uses:([[:space:]]*(.*))?$ ]] || continue
        value="${BASH_REMATCH[3]}"
        # A trailing comment starts at a whitespace-prefixed hash.
        value="${value%%[[:space:]]#*}"
        value="${value%"${value##*[![:space:]]}"}"
        value="${value#\"}"
        value="${value%\"}"
        value="${value#\'}"
        value="${value%\'}"
        if [[ "$value" == ./* ]]; then
            local_refs=$((local_refs + 1))
            continue
        fi
        checked=$((checked + 1))
        if [[ "$value" == docker://* ]]; then
            [[ "$value" =~ @sha256:[0-9a-f]{64}$ ]] && continue
            reason='docker image without an @sha256 digest'
        elif [[ "$value" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[^@[:space:]]+)?@[0-9a-f]{40}$ ]]; then
            continue
        else
            reason='not pinned to a 40-hex commit SHA'
        fi
        printf 'verify_action_pins: %s:%d: uses %s: %s\n' "$file" "$lineno" "'${value}'" "$reason" >&2
        violations=$((violations + 1))
    done < "$file"
done

if [[ $((checked + local_refs)) -eq 0 ]]; then
    printf 'verify_action_pins: FAIL, no uses: lines in %d file(s); the scan would be vacuous\n' "${#files[@]}" >&2
    exit 1
fi
if [[ "$violations" -gt 0 ]]; then
    printf 'verify_action_pins: FAIL, %d unpinned reference(s)\n' "$violations" >&2
    exit 1
fi
printf 'verify_action_pins: OK, %d pinned reference(s), %d local, %d file(s)\n' "$checked" "$local_refs" "${#files[@]}"
