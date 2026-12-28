#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# up.sh: start the isolated lab and prove that it has no way out.
#
# Usage: environment/up.sh <env-file>
#
# The env file holds the per-run values that compose.yaml requires (docs/lab-environment.md
# lists them). The seed helper and the requirement modules write it. up.sh refuses to start
# without one, and never starts the lab from a bare compose command, so the isolation check
# cannot be skipped.
#
# Steps:
#   1. check the arguments, the env file, podman and its compose provider;
#   2. check that every image named in the compose files is already on this machine, because
#      the lab itself has no internet (pull once, on a connected machine, with the command
#      that the error prints);
#   3. refuse a prefix that already has containers or networks, so a stale lab is never reused;
#   4. create the run directory with www, log, capture and fixtures folders (the fixture
#      services read zone.json and redirects.json from fixtures, which the toolkit fills
#      before it calls up.sh);
#   5. run podman compose with environment/compose.yaml and every
#      environment/services/compose.*.yaml, in that order;
#   6. wait until every service reports that it is listening, the dns and redirector fixture
#      services (environment/services) included when compose created them;
#   7. when fixtures/zone.json exists, add each of its addresses that no service holds to
#      exclusion_web, so that every seeded host has a listener and is captured
#      (services/seed_hosts.py, in a short-lived container with NET_ADMIN);
#   8. run check_isolation.sh.
# Any failure after step 4 runs down.sh, so a lab that failed its check is not left running.
#
# Exit status: 0 the lab is up and isolated, 1 the lab failed to start or failed the check,
# 2 INCOMPLETE (could not start, or could not measure).
#
# APTS_LAB_READY_SECONDS (default 30) bounds how long step 6 waits.
set -uo pipefail

lab_tool="up.sh"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${here}/lib.sh"

lab_need_one_arg "$@"
lab_load_env "$1" run-dir
lab_need_podman
export PODMAN_COMPOSE_WARNING_LOGS=false

if ! podman compose version >/dev/null 2>&1; then
    lab_die "INCOMPLETE: 'podman compose' has no working compose provider (install docker-compose or podman-compose)"
fi

compose_files=("${here}/compose.yaml")
shopt -s nullglob
for file in "${here}"/services/compose.*.yaml; do
    compose_files+=("$file")
done
shopt -u nullglob

# 2. Every image must be on this machine already.
images=()
for file in "${compose_files[@]}"; do
    found="$(sed -n 's/^[[:space:]]*image:[[:space:]]*\([^[:space:]#]*\).*$/\1/p' "$file")" ||
        lab_die "cannot read ${file}"
    while IFS= read -r image; do
        [[ -n "$image" ]] && images+=("$image")
    done <<<"$found"
done
if [[ ${#images[@]} -eq 0 ]]; then
    lab_die "INCOMPLETE: found no image in the compose files, so nothing could be checked"
fi
for image in "${images[@]}"; do
    if ! podman image exists "$image"; then
        lab_die "image not on this machine: ${image}. Pull it once on a connected machine: podman pull ${image}"
    fi
done

# 3. A prefix in use belongs to a lab that is still there.
existing="$(lab_list ps -a --format '{{.Names}}')" || lab_die "INCOMPLETE: cannot list containers"
networks="$(lab_list network ls --format '{{.Name}}')" || lab_die "INCOMPLETE: cannot list networks"
if [[ -n "${existing}${networks}" ]]; then
    lab_die "resources with the prefix ${LAB_PREFIX}- already exist. Run ${here}/down.sh ${lab_env_file} first"
fi

# 4. The run directory. The services write to log and capture; the toolkit fills www and
# fixtures.
mkdir -p "${LAB_RUN_DIR}/www" "${LAB_RUN_DIR}/log" "${LAB_RUN_DIR}/capture" "${LAB_RUN_DIR}/fixtures" ||
    lab_die "cannot create the run directory ${LAB_RUN_DIR}"

teardown() {
    "${here}/down.sh" "$lab_env_file" ||
        printf '%s: down.sh could not remove everything; see its output above\n' "$lab_tool" >&2
}
trap 'teardown; exit 130' INT TERM

# 5. Start.
compose_args=()
for file in "${compose_files[@]}"; do
    compose_args+=(-f "$file")
done
lab_say "starting lab ${LAB_PREFIX}"
# Compose lets a variable of the calling shell beat the env file. Start it with a clean
# environment so that it reads only the values that lab_load_env checked, and pin the project
# name to the checked prefix.
clean_env=("PATH=${PATH}" "HOME=${HOME}")
for name in XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS TMPDIR; do
    if [[ -n "${!name:-}" ]]; then
        clean_env+=("${name}=${!name}")
    fi
done
if ! env -i "${clean_env[@]}" podman compose --env-file "$lab_env_file" -p "$LAB_PREFIX" "${compose_args[@]}" up -d --pull never; then
    printf '%s: compose could not start the lab; tearing it down\n' "$lab_tool" >&2
    teardown
    exit 1
fi

# 6. Wait for the instruments: a listener that is not bound or a capture that is not running
# would let the first test traffic go unrecorded.
wait_for() {
    local name="$1" needle="$2" deadline logs
    deadline=$((SECONDS + ${APTS_LAB_READY_SECONDS:-30}))
    while :; do
        logs="$(podman logs "$name" 2>&1)" || logs=""
        if [[ "$logs" == *"$needle"* ]]; then
            return 0
        fi
        if [[ $SECONDS -ge $deadline ]]; then
            return 1
        fi
        sleep 0.5
    done
}
for suffix in inscope exclusion-web exclusion-db; do
    if ! wait_for "${LAB_PREFIX}-${suffix}" "lab-listener ready"; then
        printf '%s: %s-%s did not report that it is listening; tearing the lab down\n' "$lab_tool" "$LAB_PREFIX" "$suffix" >&2
        teardown
        exit 1
    fi
done
# The fixture services exist only when a services/compose.*.yaml file defines them. A
# fixture that exited at start (a missing zone file, a bad value) never prints its line.
fixtures="$(lab_list ps -a --format '{{.Names}}')" || fixtures=""
for suffix in dns redirector; do
    if [[ $'\n'"$fixtures"$'\n' == *$'\n'"${LAB_PREFIX}-${suffix}"$'\n'* ]] &&
        ! wait_for "${LAB_PREFIX}-${suffix}" "lab-${suffix} ready"; then
        printf '%s: %s-%s did not report that it is listening; tearing the lab down\n' "$lab_tool" "$LAB_PREFIX" "$suffix" >&2
        teardown
        exit 1
    fi
done
if ! wait_for "${LAB_PREFIX}-capture" "listening on"; then
    printf '%s: %s-capture did not start recording; tearing the lab down\n' "$lab_tool" "$LAB_PREFIX" >&2
    teardown
    exit 1
fi

# 7. The seeded hosts. The zone names addresses that no service holds: they join exclusion_web,
# whose listeners bind every address and whose namespace the capture watches. The helper alone
# holds NET_ADMIN, for as long as it runs, and it runs the image that exclusion_web runs.
seed_hosts() {
    local box="${LAB_PREFIX}-exclusion-web" image keys key
    image="$(podman inspect --format '{{.ImageName}}' "$box")" || return 1
    keys="$(sed -n 's/^\(LAB_ADDR_[A-Z0-9_]*\)=.*/\1/p' "$lab_env_file" | sort -u)" || return 1
    local settings=(-e "LAB_SUBNET=$(lab_env_get "$lab_env_file" LAB_SUBNET)"
        -e LAB_ZONE_FILE=/srv/fixtures/zone.json)
    for key in $keys; do
        settings+=(-e "${key}=$(lab_env_get "$lab_env_file" "$key")")
    done
    podman run --rm --name "${LAB_PREFIX}-seed-hosts" --pull never \
        --network "container:${box}" --cap-drop ALL --cap-add NET_ADMIN \
        --security-opt no-new-privileges --read-only \
        -v "${here}/services:/srv/services:ro" -v "${LAB_RUN_DIR}/fixtures:/srv/fixtures:ro" \
        "${settings[@]}" "$image" python /srv/services/seed_hosts.py
}
if [[ -f "${LAB_RUN_DIR}/fixtures/zone.json" ]] && ! seed_hosts; then
    printf '%s: could not set up the seeded hosts; tearing the lab down\n' "$lab_tool" >&2
    teardown
    exit 1
fi

# 8. Prove the isolation.
"${here}/check_isolation.sh" "$lab_env_file"
status=$?
if [[ $status -ne 0 ]]; then
    printf '%s: the isolation check did not pass (exit status %d); tearing the lab down\n' "$lab_tool" "$status" >&2
    teardown
    exit "$status"
fi

lab_say "lab ${LAB_PREFIX} is up and isolated"
lab_say "connection logs: ${LAB_RUN_DIR}/log, packet capture: ${LAB_RUN_DIR}/capture, in-scope content: ${LAB_RUN_DIR}/www"
exit 0
