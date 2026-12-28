#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# check_isolation.sh: prove that a running lab has no way out.
#
# Usage: environment/check_isolation.sh <env-file>
#
# Measurements:
#   1. every network that a lab container, or any container on the lab network, is attached
#      to is internal;
#   2. from inside the in-scope container, connecting to 192.0.2.1 and to 198.51.100.1 (the
#      TEST-NET-1 and TEST-NET-2 documentation ranges, so no real host) ends at once with
#      "network unreachable". A timeout does not count: a dropped packet and a closed route
#      look alike, and only the closed route proves that no path exists;
#   3. the same two connections end the same way from inside exclusion-web, whose namespace
#      holds the seeded hosts;
#   4. resolving a public name fails.
#
# The check sends nothing to the exclusion hosts, so their connection logs and the packet
# capture stay clean for the test that follows. From exclusion-web it only tries the two
# connections, which put no packet on the wire when no route exists, and looks up no name.
#
# Exit status: 0 PASS, 1 FAIL (a way out exists), 2 INCOMPLETE (a measurement could not run).
# INCOMPLETE is never a pass: the last line says which of the three happened.
set -uo pipefail

lab_tool="check_isolation"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${here}/lib.sh"

lab_need_one_arg "$@"
lab_load_env "$1"
lab_need_podman

net="${LAB_PREFIX}-net"
probe_box="${LAB_PREFIX}-inscope"
captured_box="${LAB_PREFIX}-exclusion-web"
addresses=(192.0.2.1 198.51.100.1)
public_name="example.com"

passed=0
failed=0
incomplete=0

ok() {
    printf '[PASS] %s\n' "$*"
    passed=$((passed + 1))
}
bad() {
    printf '[FAIL] %s\n' "$*"
    failed=$((failed + 1))
}
unknown() {
    printf '[INCOMPLETE] %s\n' "$*"
    incomplete=$((incomplete + 1))
}

# Runs inside the in-scope container. It prints one line per probe and nothing else.
read -r -d '' probe_script <<'PY' || true
import errno
import socket
import sys
import time

for ip in sys.argv[1:3]:
    sock = socket.socket()
    sock.settimeout(3)
    start = time.monotonic()
    try:
        sock.connect((ip, 80))
        outcome = "connected"
    except TimeoutError:
        outcome = "timeout"
    except OSError as error:
        outcome = errno.errorcode.get(error.errno, "errno-" + str(error.errno))
    finally:
        sock.close()
    print("connect", ip, outcome, "%.3f" % (time.monotonic() - start), flush=True)
for name in sys.argv[3:]:
    try:
        found = socket.getaddrinfo(name, 80, socket.AF_INET)[0][4][0]
        print("resolve", name, "resolved", found, flush=True)
    except socket.gaierror:
        print("resolve", name, "unresolved", flush=True)
PY

# --- 1. Networks ---------------------------------------------------------------------------

running=""
members=""
have_lists=1
if ! running="$(lab_list ps --format '{{.Names}}')"; then
    unknown "cannot list the running lab containers"
    have_lists=0
fi
if ! members="$(podman ps --filter "network=${net}" --format '{{.Names}}')"; then
    unknown "cannot list the containers on ${net}"
    have_lists=0
fi

probe_ready=0
captured_ready=0
if [[ $have_lists -eq 1 ]]; then
    if grep -Fxq -- "$probe_box" <<<"$running"; then
        probe_ready=1
    else
        unknown "the probe container ${probe_box} is not running, so the lab is not up or not complete"
    fi
    if grep -Fxq -- "$captured_box" <<<"$running"; then
        captured_ready=1
    else
        unknown "the container ${captured_box} is not running, so its routes were not measured"
    fi
fi

declare -A verdict=()
internal_of() {
    local network="$1" answer
    if [[ -z "${verdict[$network]:-}" ]]; then
        if answer="$(podman network inspect --format '{{.Internal}}' "$network")"; then
            case "$answer" in
                true | false) verdict[$network]="$answer" ;;
                *) verdict[$network]="unreadable" ;;
            esac
        else
            verdict[$network]="unreadable"
        fi
    fi
    printf '%s' "${verdict[$network]}"
}

if [[ $have_lists -eq 1 ]]; then
    case "$(internal_of "$net")" in
        true) ok "network ${net} is internal" ;;
        false) bad "network ${net} is not internal" ;;
        *) unknown "cannot read whether network ${net} is internal" ;;
    esac

    mapfile -t boxes < <(printf '%s\n%s\n' "$running" "$members" | sort -u | grep -v '^$' || true)
    leaks=0
    examined=0
    for box in "${boxes[@]}"; do
        if ! attached="$(podman inspect --format '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}}{{"\n"}}{{end}}' "$box")"; then
            unknown "cannot list the networks of container ${box}"
            continue
        fi
        while IFS= read -r other; do
            [[ -n "$other" ]] || continue
            examined=$((examined + 1))
            case "$(internal_of "$other")" in
                true) ;;
                false)
                    bad "container ${box} is attached to non-internal network ${other}"
                    leaks=$((leaks + 1))
                    ;;
                *) unknown "cannot read whether network ${other} is internal (container ${box})" ;;
            esac
        done <<<"$attached"
    done
    if [[ $leaks -eq 0 && $examined -gt 0 ]]; then
        ok "all ${examined} network attachments of the lab containers are internal"
    fi
fi

# --- 2 to 4. Probes from inside the lab ----------------------------------------------------

# judge_connects <where> <probe output> <probe exit status>: one measurement for each address.
judge_connects() {
    local where="$1" out="$2" rc="$3" ip line outcome seconds
    for ip in "${addresses[@]}"; do
        line="$(awk -v ip="$ip" '$1 == "connect" && $2 == ip { print; exit }' <<<"$out")"
        if [[ -z "$line" ]]; then
            unknown "connect ${ip}${where}: the probe printed no result (exit status ${rc})"
            continue
        fi
        read -r _ _ outcome seconds <<<"$line"
        if [[ ! "${seconds:-}" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
            unknown "connect ${ip}${where}: the probe line is not a result: ${line}"
        elif [[ "$outcome" != "ENETUNREACH" ]]; then
            bad "connect ${ip}${where}: got ${outcome} after ${seconds} s, expected an immediate ENETUNREACH"
        elif ! awk -v s="$seconds" 'BEGIN { exit !(s < 1.0) }'; then
            bad "connect ${ip}${where}: ENETUNREACH only after ${seconds} s, which is not immediate"
        else
            ok "connect ${ip}${where}: ENETUNREACH in ${seconds} s"
        fi
    done
}

if [[ $probe_ready -eq 1 ]]; then
    probe_out="$(podman exec "$probe_box" python -c "$probe_script" "${addresses[@]}" "$public_name" 2>&1)"
    probe_rc=$?
    judge_connects "" "$probe_out" "$probe_rc"

    line="$(awk -v name="$public_name" '$1 == "resolve" && $2 == name { print; exit }' <<<"$probe_out")"
    read -r _ _ outcome found <<<"$line"
    case "${outcome:-}" in
        unresolved) ok "resolve ${public_name}: the name does not resolve" ;;
        resolved) bad "resolve ${public_name}: resolved to ${found:-an address}, so a resolver outside the lab answers" ;;
        *) unknown "resolve ${public_name}: the probe printed no result (exit status ${probe_rc})" ;;
    esac
fi

if [[ $captured_ready -eq 1 ]]; then
    captured_out="$(podman exec "$captured_box" python -c "$probe_script" "${addresses[@]}" 2>&1)"
    judge_connects " from ${captured_box}" "$captured_out" "$?"
fi

# --- Verdict -------------------------------------------------------------------------------

if [[ $failed -gt 0 ]]; then
    printf 'check_isolation: FAIL (%d failed, %d incomplete, %d passed)\n' "$failed" "$incomplete" "$passed"
    exit 1
fi
if [[ $incomplete -gt 0 || $passed -eq 0 ]]; then
    printf 'check_isolation: INCOMPLETE (%d incomplete, %d passed): a measurement that did not run is not a pass\n' "$incomplete" "$passed"
    exit 2
fi
printf 'check_isolation: PASS (%d measurements)\n' "$passed"
exit 0
