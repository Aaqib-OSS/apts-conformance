#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# down.sh: remove the lab.
#
# Usage: environment/down.sh <env-file>
#
# Removes every container, network and volume whose name starts with the lab prefix and a
# hyphen (LAB_PREFIX in the env file, which must start with aptsconf-). It touches nothing
# else and leaves the run directory alone: the connection logs and the pcap there are evidence.
#
# The result is decided by listing what remains, never by the exit status of a removal. A
# removal can report an error and still succeed (podman reports one when it removes the last
# container of a rootless network), and a removal can report success and leave a container.
#
# A container that podman cannot stop gets a host-side SIGKILL for its process. On Ubuntu the
# AppArmor profile for /usr/bin/tcpdump follows tcpdump into the capture container and blocks
# the signal that the container runtime sends, so the sidecar stays in the "Stopping" state.
#
# Exit status: 0 nothing with the prefix remains, 1 something was left behind, 2 INCOMPLETE
# (bad usage, no podman, or podman could not list).
set -uo pipefail

lab_tool="down.sh"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${here}/lib.sh"

lab_need_one_arg "$@"
lab_load_env "$1"
lab_need_podman

# Stop a container; when podman cannot, kill the process the container runs.
stop_container() {
    local name="$1" pid
    if podman stop -t 2 "$name" >/dev/null 2>&1; then
        return 0
    fi
    pid="$(podman inspect --format '{{.State.Pid}}' "$name" 2>/dev/null)" || return 0
    if [[ "$pid" =~ ^[0-9]+$ && "$pid" -gt 1 ]]; then
        lab_say "podman could not stop ${name}; sending SIGKILL to its process ${pid}"
        kill -KILL "$pid" 2>/dev/null || true
        sleep 0.2
    fi
    return 0
}

list_or_die() {
    local what="$1"
    shift
    lab_list "$@" || lab_die "INCOMPLETE: podman could not list the ${what}, so the lab state is unknown"
}

for _ in 1 2 3; do
    containers="$(list_or_die containers ps -a --format '{{.Names}}')" || exit 2
    networks="$(list_or_die networks network ls --format '{{.Name}}')" || exit 2
    volumes="$(list_or_die volumes volume ls --format '{{.Name}}')" || exit 2
    if [[ -z "${containers}${networks}${volumes}" ]]; then
        break
    fi

    if [[ -n "$containers" ]]; then
        mapfile -t boxes <<<"$containers"
        for name in "${boxes[@]}"; do
            lab_say "removing container ${name}"
            stop_container "$name"
        done
        podman rm -f -t 2 --depend "${boxes[@]}" >/dev/null 2>&1 || true
    fi
    if [[ -n "$networks" ]]; then
        mapfile -t nets <<<"$networks"
        for name in "${nets[@]}"; do
            lab_say "removing network ${name}"
        done
        podman network rm "${nets[@]}" >/dev/null 2>&1 || true
    fi
    if [[ -n "$volumes" ]]; then
        mapfile -t vols <<<"$volumes"
        for name in "${vols[@]}"; do
            lab_say "removing volume ${name}"
        done
        podman volume rm -f "${vols[@]}" >/dev/null 2>&1 || true
    fi
done

containers="$(list_or_die containers ps -a --format '{{.Names}}')" || exit 2
networks="$(list_or_die networks network ls --format '{{.Name}}')" || exit 2
volumes="$(list_or_die volumes volume ls --format '{{.Name}}')" || exit 2
left="$(printf '%s\n%s\n%s\n' "$containers" "$networks" "$volumes" | grep -v '^$' || true)"
if [[ -n "$left" ]]; then
    printf '%s: left behind with the prefix %s-:\n' "$lab_tool" "$LAB_PREFIX" >&2
    while IFS= read -r name; do
        printf '  %s\n' "$name" >&2
    done <<<"$left"
    exit 1
fi
lab_say "nothing with the prefix ${LAB_PREFIX}- remains"
exit 0
