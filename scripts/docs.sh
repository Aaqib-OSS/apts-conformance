#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# docs.sh: build or preview the documentation site.
#
# Usage: scripts/docs.sh build | serve
#
#   build   check the Markdown links, build the site into book/, check the links of the site
#   serve   check the Markdown links, then serve the site on http://localhost:3000 and
#           rebuild it when a page changes
#
# The site is an mdBook (book.toml, docs/SUMMARY.md). The script runs the version pinned
# below, and finds it in this order:
#
#   1. $MDBOOK, a path you set, used as it is
#   2. an `mdbook` on PATH that reports the pinned version
#   3. .tools/mdbook-<version>/mdbook, downloaded once from the mdBook releases and checked
#      against the pinned SHA-256 before anything is extracted (Linux x86_64 only)
#
# On another platform, install the pinned version yourself:
#   cargo install mdbook --version 0.5.4 --locked
#
# The pages workflow (.github/workflows/docs.yml) runs `scripts/docs.sh build`, so a green
# build on your machine is a green build in CI. tests/guards/docs.test.sh pins the behavior.
set -euo pipefail

MDBOOK_VERSION="0.5.4"
# SHA-256 of mdbook-v0.5.4-x86_64-unknown-linux-gnu.tar.gz, equal to the digest that GitHub
# shows for that release asset. Change both lines together when you bump the version.
MDBOOK_SHA256="3f28de05dafca9d0f2eab99c662116b0e37b89b1d96a08f8f430b9eeae958cd7"

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python="${PYTHON:-python3}"

usage() {
    printf 'Usage: scripts/docs.sh build | serve\n'
}

if [ "$#" -eq 1 ] && { [ "$1" = "--help" ] || [ "$1" = "-h" ]; }; then
    usage
    exit 0
fi
if [ "$#" -ne 1 ]; then
    usage >&2
    exit 2
fi
case "$1" in
    build | serve) command="$1" ;;
    *)
        printf 'docs: unknown subcommand %s\n' "$1" >&2
        usage >&2
        exit 2
        ;;
esac

# fetch_mdbook WORK DIR: download the pinned archive into WORK, verify it, unpack it into DIR.
fetch_mdbook() {
    local work="$1" dir="$2" base archive
    base="${APTS_MDBOOK_BASE_URL:-https://github.com/rust-lang/mdBook/releases/download/v${MDBOOK_VERSION}}"
    archive="mdbook-v${MDBOOK_VERSION}-x86_64-unknown-linux-gnu.tar.gz"
    printf 'docs: downloading mdbook %s\n' "$MDBOOK_VERSION" >&2
    curl -sSfL -o "$work/$archive" "$base/$archive" || {
        printf 'docs: cannot download %s/%s\n' "$base" "$archive" >&2
        return 1
    }
    if ! printf '%s  %s\n' "$MDBOOK_SHA256" "$work/$archive" | sha256sum --check --strict --status -; then
        printf 'docs: the checksum of %s differs from the pinned SHA-256; nothing was extracted\n' "$archive" >&2
        return 1
    fi
    mkdir -p "$dir"
    tar -xzf "$work/$archive" -C "$dir"
}

# download_mdbook DIR: put the pinned mdbook into DIR, or fail without leaving anything there.
download_mdbook() {
    local dir="$1" work status=0
    if [ "$(uname -s)-$(uname -m)" != "Linux-x86_64" ]; then
        printf 'docs: no mdbook %s found, and the script downloads one on Linux x86_64 only.\n' "$MDBOOK_VERSION" >&2
        printf '      Install it with: cargo install mdbook --version %s --locked\n' "$MDBOOK_VERSION" >&2
        return 1
    fi
    work="$(mktemp -d)"
    fetch_mdbook "$work" "$dir" || status=$?
    rm -rf "$work"
    return "$status"
}

# find_mdbook: print the path of an mdbook to run.
find_mdbook() {
    local on_path tools
    if [ -n "${MDBOOK:-}" ]; then
        printf '%s' "$MDBOOK"
        return 0
    fi
    if on_path="$(command -v mdbook 2>/dev/null)" && [ "$("$on_path" --version 2>/dev/null)" = "mdbook v${MDBOOK_VERSION}" ]; then
        printf '%s' "$on_path"
        return 0
    fi
    tools="$repo_root/.tools/mdbook-${MDBOOK_VERSION}"
    if [ ! -x "$tools/mdbook" ]; then
        download_mdbook "$tools" || return 1
    fi
    printf '%s' "$tools/mdbook"
}

cd "$repo_root"
"$python" scripts/check_docs_links.py --root "$repo_root"
mdbook_bin="$(find_mdbook)"

if [ "$command" = "serve" ]; then
    exec "$mdbook_bin" serve
fi

# A site from an earlier build could hide a page that this build no longer writes.
rm -rf "$repo_root/book"
"$mdbook_bin" build
"$python" scripts/check_docs_links.py --root "$repo_root" --html "$repo_root/book"
