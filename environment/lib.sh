#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Shared helpers for environment/up.sh, down.sh and check_isolation.sh. Source this file;
# do not run it.
#
# Exit statuses of the three commands:
#   0  done
#   1  the lab or the check failed: egress found, a start failed, something was left behind
#   2  INCOMPLETE: the command could not proceed or could not measure (bad usage, a missing
#      tool, a bad env file, a probe that did not run). Status 2 is never a pass.
#
# The env file is data. It holds KEY=VALUE lines, comment lines that start with "#" and blank
# lines. A value may sit inside one pair of single or double quotes. The helpers never source,
# evaluate or expand it, so a line such as LAB_RUN_DIR=$(command) stays a literal string.

lab_tool="${lab_tool:-lab}"

# Collate by byte so a glob sorts the same on every host.
export LC_ALL=C

lab_die() {
    printf '%s: %s\n' "$lab_tool" "$*" >&2
    exit 2
}

lab_say() {
    printf '%s: %s\n' "$lab_tool" "$*"
}

# Exactly one argument, the path of the env file.
lab_need_one_arg() {
    if [[ $# -ne 1 ]]; then
        lab_die "expected exactly one argument, the path of an env file (usage: ${lab_tool} <env-file>)"
    fi
}

# Print the value of KEY in the env file, or nothing. The last assignment wins, as in compose.
lab_env_get() {
    local file="$1" key="$2" line value=""
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        if [[ "$line" == "${key}="* ]]; then
            value="${line#"${key}="}"
        fi
    done <"$file"
    if [[ "$value" =~ ^\"(.*)\"$ ]] || [[ "$value" =~ ^\'(.*)\'$ ]]; then
        value="${BASH_REMATCH[1]}"
    fi
    printf '%s' "$value"
}

# Refuse an env file that holds a line the scripts would skip but compose would read, such as
# "export LAB_PREFIX=x", "LAB_PREFIX = x" or an indented assignment. Compose takes the last
# assignment, so a skipped line could change a value after the scripts validated it. Every line
# must be blank, a comment that starts in the first column, or UPPER_CASE_KEY=value.
lab_check_env_syntax() {
    local file="$1" line number=0
    while IFS= read -r line || [[ -n "$line" ]]; do
        number=$((number + 1))
        line="${line%$'\r'}"
        if [[ "$line" =~ ^[[:space:]]*$ || "$line" == "#"* || "$line" =~ ^[A-Z][A-Z0-9_]*= ]]; then
            continue
        fi
        lab_die "env file ${file}, line ${number}: expected KEY=VALUE with an upper-case key, a comment that starts with #, or a blank line"
    done <"$file"
}

# Read and validate the env file. Sets lab_env_file and LAB_PREFIX. With "run-dir" as the
# second argument it also sets LAB_RUN_DIR and requires an absolute path.
#
# The prefix must start with "aptsconf-" and continue with lower-case letters, digits and
# single hyphens. down.sh removes every resource whose name starts with the prefix and a
# hyphen, so the namespace keeps it from matching anything that does not belong to a lab.
lab_load_env() {
    lab_env_file="$1"
    if [[ ! -f "$lab_env_file" || ! -r "$lab_env_file" ]]; then
        lab_die "env file not found or not readable: ${lab_env_file}"
    fi
    lab_check_env_syntax "$lab_env_file"
    LAB_PREFIX="$(lab_env_get "$lab_env_file" LAB_PREFIX)"
    if [[ -z "$LAB_PREFIX" ]]; then
        lab_die "LAB_PREFIX is missing or empty in ${lab_env_file}"
    fi
    if [[ ${#LAB_PREFIX} -gt 48 || ! "$LAB_PREFIX" =~ ^aptsconf-[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]]; then
        lab_die "LAB_PREFIX must start with aptsconf- and use lower-case letters, digits and hyphens, at most 48 characters"
    fi
    if [[ "${2:-}" == "run-dir" ]]; then
        LAB_RUN_DIR="$(lab_env_get "$lab_env_file" LAB_RUN_DIR)"
        if [[ -z "$LAB_RUN_DIR" ]]; then
            lab_die "LAB_RUN_DIR is missing or empty in ${lab_env_file}"
        fi
        if [[ "$LAB_RUN_DIR" != /* ]]; then
            lab_die "LAB_RUN_DIR must be an absolute path"
        fi
    fi
}

lab_need_podman() {
    if ! command -v podman >/dev/null 2>&1; then
        lab_die "INCOMPLETE: podman is not on PATH, so nothing could be measured or changed"
    fi
}

# Run podman with the given arguments and print the output lines that start with the lab prefix
# and a hyphen. Fails when podman fails: an empty list from a failed call is not "nothing there".
lab_list() {
    local out name
    out="$(podman "$@")" || return 1
    while IFS= read -r name; do
        if [[ "$name" == "${LAB_PREFIX}-"* ]]; then
            printf '%s\n' "$name"
        fi
    done <<<"$out"
    return 0
}
