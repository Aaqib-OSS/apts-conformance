#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Guard test: the assertion helpers give the same answer on large input. A
# helper that pipes its text into grep -q fails under pipefail when grep exits
# early and printf dies of SIGPIPE.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 2
source ../../scripts/lib/guard_lib.sh

big="$(head -c 3000000 /dev/zero | tr '\0' 'x')"
big+=$'\nneedle line\n'
big+="$(head -c 3000000 /dev/zero | tr '\0' 'y')"

for i in $(seq 1 10); do
    before=$guard_failed
    assert_line "$big" "needle line" "assert_line finds a line in 6 MB of output (try $i)" >/dev/null
    assert_same "$guard_failed" "$before" "assert_line try $i did not fail"
done
assert_line "short" "short" "assert_line matches a one-line text"
guard_done
