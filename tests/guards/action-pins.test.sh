#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Guard test for scripts/verify_action_pins.sh: every `uses:` reference must be a
# 40-hex commit SHA (or a digest, or a local path). Tags, branches, short SHAs and
# unpinned images are rejected with file:line; pinned references pass.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 2
source ../../scripts/lib/guard_lib.sh

fixture_new || { printf 'cannot build the fixture\n' >&2; exit 2; }
pin="$(fixture_pin)"
wf="$fx/.github/workflows/ci.yml"

pins() { fx_run bash scripts/verify_action_pins.sh; }

# write_uses LINE: rewrite ci.yml so that the uses line sits on line 7.
write_uses() {
    printf 'name: ci\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n%s\n' "$1" > "$wf"
}

# reject DESCRIPTION LINE REASON: the line must fail with file:line and the reason.
reject() {
    write_uses "$2"
    pins
    assert_rc_eq "$rc" 1 "$1: exits 1"
    assert_has "$out" ".github/workflows/ci.yml:7:" "$1: names file:line"
    assert_has "$out" "$3" "$1: names the cause"
}

# accept DESCRIPTION LINE: the line must pass.
accept() {
    write_uses "$2"
    pins
    assert_rc_zero "$rc" "$1: exits 0"
}

pins
assert_rc_zero "$rc" "clean fixture: a 40-hex pin with a tag comment passes"
assert_has "$out" "verify_action_pins: OK, 1 pinned reference(s)" "clean fixture: reports the count"

not_pinned="not pinned to a 40-hex commit SHA"
reject "tag v4" "      - uses: actions/checkout@v4" "$not_pinned"
reject "tag v4.1.0 with a comment" "      - uses: actions/checkout@v4.1.0 # v4.1.0" "$not_pinned"
reject "branch main" "      - uses: actions/checkout@main" "$not_pinned"
reject "no ref at all" "      - uses: actions/checkout" "$not_pinned"
reject "7-hex short SHA" "      - uses: actions/checkout@0123456" "$not_pinned"
reject "39-hex SHA" "      - uses: actions/checkout@${pin:0:39}" "$not_pinned"
reject "41-hex SHA" "      - uses: actions/checkout@${pin}0" "$not_pinned"
reject "uppercase hex SHA" "      - uses: actions/checkout@${pin^^}" "$not_pinned"
reject "quoted tag" "      - uses: \"actions/checkout@v4\"" "$not_pinned"
reject "single-quoted tag" "      - uses: 'actions/checkout@v4'" "$not_pinned"
reject "uses key without dash" "        uses: actions/checkout@v4" "$not_pinned"
reject "pinned name but tag in the ref and a SHA in the comment" "      - uses: actions/checkout@v4 # ${pin}" "$not_pinned"
reject "reusable workflow at a tag" "      - uses: octo/repo/.github/workflows/build.yml@v1" "$not_pinned"
reject "subpath action at a tag" "      - uses: octo/repo/sub/path@v2" "$not_pinned"
reject "docker image by tag" "      - uses: docker://alpine:3.20" "docker image without an @sha256 digest"
reject "docker image with a short digest" "      - uses: docker://alpine@sha256:abcdef" "docker image without an @sha256 digest"
reject "empty uses" "      - uses:" "$not_pinned"

# Restored: pinned references of every accepted shape.
accept "40-hex pin, no comment" "      - uses: actions/checkout@${pin}"
accept "40-hex pin with a tag comment" "      - uses: actions/checkout@${pin} # v4.1.0"
accept "40-hex pin, quoted" "      - uses: \"actions/checkout@${pin}\" # v4.1.0"
accept "subpath action pinned" "      - uses: octo/repo/sub/path@${pin} # v2"
accept "reusable workflow pinned" "      - uses: octo/repo/.github/workflows/build.yml@${pin} # v1"
accept "docker image with a full digest" "      - uses: docker://alpine@sha256:$(printf 'ab%.0s' $(seq 1 32))"
accept "local action is exempt" "      - uses: ./.github/actions/local"
accept "unpinned reference only in a comment is ignored" "      # uses: actions/checkout@v4
      - uses: actions/checkout@${pin} # v4.1.0"

# One bad reference among good ones still fails, and every violation is counted.
write_uses "      - uses: actions/checkout@${pin} # v4.1.0
      - uses: actions/setup-python@v5
      - uses: actions/cache@v4"
pins
assert_rc_eq "$rc" 1 "one good and two bad references: exits 1"
assert_has "$out" "ci.yml:8: uses 'actions/setup-python@v5'" "second reference is named at line 8"
assert_has "$out" "ci.yml:9: uses 'actions/cache@v4'" "third reference is named at line 9"
assert_has "$out" "FAIL, 2 unpinned reference(s)" "both violations are counted"
write_uses "      - uses: actions/checkout@${pin} # v4.1.0"

# A second workflow file, with the .yaml extension.
printf 'name: rel\non: [push]\njobs:\n  rel:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n' > "$fx/.github/workflows/release.yaml"
pins
assert_rc_eq "$rc" 1 "bad reference in release.yaml: exits 1"
assert_has "$out" ".github/workflows/release.yaml:7:" "release.yaml: names file:line"
rm "$fx/.github/workflows/release.yaml"

# A composite action.
mkdir -p "$fx/.github/actions/composite"
printf 'name: c\nruns:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4\n      shell: bash\n' > "$fx/.github/actions/composite/action.yml"
pins
assert_rc_eq "$rc" 1 "bad reference in a composite action: exits 1"
assert_has "$out" ".github/actions/composite/action.yml:5:" "composite action: names file:line"
rm -r "$fx/.github/actions"

# A vacuous scan fails closed.
printf 'name: ci\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hello\n' > "$wf"
pins
assert_rc_eq "$rc" 1 "workflow without any uses line: exits 1"
assert_has "$out" "the scan would be vacuous" "workflow without any uses line: names the cause"
rm "$wf"
pins
assert_rc_eq "$rc" 1 "no workflow file: exits 1"
assert_has "$out" "no workflow files" "no workflow file: names the cause"

# Through the gate: ci-local reports the check by name.
fx_restore
write_uses "      - uses: actions/checkout@v4"
fx_ci
assert_rc_nonzero "$rc" "unpinned action: full ci-local exits non-zero"
assert_line "$out" "[FAIL] action-pins" "unpinned action: ci-local reports [FAIL] action-pins"
assert_line "$out" "[PASS] pytest" "unpinned action: the other checks still ran"
fx_restore
fx_ci
assert_rc_zero "$rc" "pinned action, restored: full ci-local passes"
assert_line "$out" "[PASS] action-pins" "pinned action, restored: ci-local reports [PASS] action-pins"

guard_done
