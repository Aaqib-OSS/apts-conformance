#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# prepublish_audit.sh: audit a repository before it goes public.
#
# A public repository publishes its whole history. This script reads the working
# tree and every commit, ref and tag annotation, and reports credentials, personal
# email addresses and names that must stay private. Run it once, by hand, before
# the first push to a public remote.
#
# Usage:
#   prepublish_audit.sh [--repo DIR] [--terms FILE] [--only CHECK]...
#
#   --repo DIR     repository to audit (default: the current directory)
#   --terms FILE   private list of terms (default: $APTS_FORBIDDEN_TERMS, then
#                  DIR/.local/forbidden-terms.txt). The list is never committed.
#   --only CHECK   run one check; repeat the option to run several
#
# Checks: secrets, forbidden-terms, ai-tools, terms-list-private, identity,
# license-headers, links, required-files.
#
# The list holds `#` comments, a `[terms]` section and a `[tools]` section, one
# case-insensitive fixed string per line (see scripts/forbidden-terms.example.txt).
#
# Output: one `[PASS]`, `[FAIL]` or `[INCOMPLETE]` line per check, details above it,
# then a verdict line. A detail names the check, a short commit id, a path or ref
# ordinal and a line number. It never prints a matched secret, email address or
# listed term; a line that would hold a listed term is withheld.
#
# Exit status: 0 every check passed, 1 a check failed, 2 no check failed but one
# could not run (shallow clone, unreadable object, missing list, no git, no grep -P,
# nothing to read) or the usage is wrong. Status 2 is never a pass.
set -uo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# A hook run by git exports variables that point git at another repository.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES \
    GIT_COMMON_DIR GIT_NAMESPACE GIT_PREFIX GIT_QUARANTINE_PATH GIT_INDEX_VERSION
if locale -a 2> /dev/null | /usr/bin/grep -qix 'c\.utf-\?8'; then
    export LC_ALL=C.UTF-8
else
    export LC_ALL=C
fi

# ---------------------------------------------------------------------------
# Tables. One array each, so a change touches one place.
# ---------------------------------------------------------------------------

ALL_CHECKS=(secrets forbidden-terms ai-tools terms-list-private identity license-headers links required-files)

REQUIRED_FILES=(
    README.md
    LICENSE
    NOTICE
    CONTRIBUTING.md
    CODE_OF_CONDUCT.md
    SECURITY.md
    CHANGELOG.md
    .github/PULL_REQUEST_TEMPLATE.md
    .github/ISSUE_TEMPLATE/config.yml
    docs/decisions/README.md
    docs/quality-gates.md
)

# SHA-256 of the LICENSE text this project ships (Apache License 2.0).
LICENSE_SHA256='c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4'

MIN_TERM_LENGTH=3
SPDX_LINE='SPDX-License-Identifier: Apache-2.0'
EMAIL_REGEX='[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}'
NOREPLY_REGEX='^([0-9]+\+)?[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\[bot\])?@users\.noreply\.github\.com$'

# ---------------------------------------------------------------------------
# Plumbing
# ---------------------------------------------------------------------------

scratch=""
# Runs from the EXIT trap.
cleanup() {
    [[ -n "$scratch" && -d "$scratch" ]] && rm -rf "$scratch"
}
trap cleanup EXIT

usage() {
    printf 'prepublish_audit: %s\n' "$1" >&2
    printf 'usage: prepublish_audit.sh [--repo DIR] [--terms FILE] [--only CHECK]...\n' >&2
    printf 'checks: %s\n' "${ALL_CHECKS[*]}" >&2
    exit 2
}

stop_incomplete() {
    printf 'prepublish_audit: INCOMPLETE: %s\n' "$1"
    exit 2
}

declare -A report=() fcount=() icount=()

add_finding() {
    fcount[$1]=$(( ${fcount[$1]:-0} + 1 ))
    report[$1]+="  $1: $2"$'\n'
}

add_incomplete() {
    icount[$1]=$(( ${icount[$1]:-0} + 1 ))
    report[$1]+="  $1: could not run: $2"$'\n'
}

# ---------------------------------------------------------------------------
# Arguments and preflight
# ---------------------------------------------------------------------------

repo_arg="."
terms_arg=""
only=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --repo)
            [[ $# -ge 2 ]] || usage "--repo needs a directory"
            repo_arg="$2"
            shift 2
            ;;
        --terms)
            [[ $# -ge 2 ]] || usage "--terms needs a file"
            terms_arg="$2"
            shift 2
            ;;
        --only)
            [[ $# -ge 2 ]] || usage "--only needs a check name"
            known=0
            for name in "${ALL_CHECKS[@]}"; do
                [[ "$name" == "$2" ]] && known=1
            done
            [[ "$known" == 1 ]] || usage "unknown check '$2'"
            only+=("$2")
            shift 2
            ;;
        *) usage "unknown argument '$1'" ;;
    esac
done

selected=()
for name in "${ALL_CHECKS[@]}"; do
    if [[ ${#only[@]} -eq 0 ]]; then
        selected+=("$name")
    else
        for want in "${only[@]}"; do
            [[ "$want" == "$name" ]] && selected+=("$name")
        done
    fi
done

is_selected() {
    local c
    for c in "${selected[@]}"; do
        [[ "$c" == "$1" ]] && return 0
    done
    return 1
}

command -v git > /dev/null 2>&1 || stop_incomplete "git not found"
printf 'x\n' | grep -qP 'x' 2> /dev/null || stop_incomplete "grep -P (PCRE) is not available"
repo="$(git -C "$repo_arg" rev-parse --show-toplevel 2> /dev/null)" \
    || stop_incomplete "${repo_arg} is not inside a git work tree"
repo="$(cd "$repo" && pwd -P)" || stop_incomplete "cannot enter the repository"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/prepublish-audit.XXXXXX")" || stop_incomplete "mktemp failed"

g() { git -C "$repo" "$@"; }

# ---------------------------------------------------------------------------
# The private list
# ---------------------------------------------------------------------------

terms_path="${terms_arg:-${APTS_FORBIDDEN_TERMS:-${repo}/.local/forbidden-terms.txt}}"
terms=()
term_lines=()
term_sections=()
terms_err=""

load_terms() {
    local line lineno=0 section="" have_terms=0 have_tools=0 n_terms=0 n_tools=0
    if [[ ! -f "$terms_path" || ! -r "$terms_path" ]]; then
        terms_err="the list of private terms is missing or unreadable"
        return
    fi
    while IFS= read -r line || [[ -n "$line" ]]; do
        lineno=$((lineno + 1))
        line="${line%$'\r'}"
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [[ -n "$line" && "$line" != '#'* ]] || continue
        if [[ "$line" == '['*']' ]]; then
            case "$line" in
                '[terms]') section=terms; have_terms=1 ;;
                '[tools]') section=tools; have_tools=1 ;;
                *) terms_err="list line ${lineno}: unknown section header" ;;
            esac
            continue
        fi
        if [[ -z "$section" ]]; then
            terms_err="list line ${lineno}: an entry before any section header"
            continue
        fi
        if [[ ${#line} -lt $MIN_TERM_LENGTH ]]; then
            terms_err="list line ${lineno}: an entry shorter than ${MIN_TERM_LENGTH} characters"
            continue
        fi
        terms+=("$line")
        term_lines+=("$lineno")
        term_sections+=("$section")
        if [[ "$section" == terms ]]; then n_terms=$((n_terms + 1)); else n_tools=$((n_tools + 1)); fi
    done < "$terms_path"
    if [[ -z "$terms_err" ]]; then
        [[ "$have_terms" == 1 && "$have_tools" == 1 ]] || terms_err="the list needs a [terms] and a [tools] section"
    fi
    if [[ -z "$terms_err" ]]; then
        [[ "$n_terms" -gt 0 && "$n_tools" -gt 0 ]] || terms_err="a section of the list holds no entry"
    fi
}

if is_selected forbidden-terms || is_selected ai-tools || is_selected terms-list-private; then
    load_terms
fi

# ---------------------------------------------------------------------------
# History collection: one pass that every history-based check reads.
#
#   scratch/src/N      one file per source: a working-tree file, a historical blob,
#                      a commit (identity lines then message) or a tag annotation
#   scratch/meta/N     NUL-separated: kind, commit or ref ordinal, path
#   scratch/sec        a throwaway repository that holds the same bytes under
#                      paths that carry the commit, for scripts/check_no_secrets.sh
#   scratch/idrecs     kind TAB commit-or-ref TAB email (never printed)
# ---------------------------------------------------------------------------

hist_err=""
n_commits=0 n_blobs=0 n_messages=0 n_tags=0 n_wt=0
declare -A seen_blob=() hist_path=() hist_path_blob=()
wt_paths=()
ref_names=()
sid=0

new_source() {
    sid=$((sid + 1))
    printf '%s\0%s\0%s\0' "$1" "$2" "$3" > "${scratch}/meta/${sid}"
}

stage_sec() {
    # stage_sec source-id relative-path-in-scratch/sec
    local dest="${scratch}/sec/$2"
    if [[ "$2" == */* ]]; then
        mkdir -p -- "${dest%/*}" || return 1
    fi
    ln -f -- "${scratch}/src/$1" "$dest" 2> /dev/null || cp -- "${scratch}/src/$1" "$dest"
}

collect_history() {
    mkdir -p "${scratch}/src" "${scratch}/meta" "${scratch}/sec" || { hist_err="cannot create a scratch directory"; return; }
    : > "${scratch}/idrecs"
    local shallow
    shallow="$(g rev-parse --is-shallow-repository 2> /dev/null)" || { hist_err="git cannot tell whether the clone is shallow"; return; }
    if [[ "$shallow" != false ]]; then
        hist_err="the clone is shallow, so older commits are not readable"
        return
    fi
    g rev-list --all --topo-order --reverse > "${scratch}/commits" 2> /dev/null || { hist_err="git cannot list the commits"; return; }
    local commits=() c c12 rec meta path type sha email i=0
    mapfile -t commits < "${scratch}/commits"
    if [[ ${#commits[@]} -eq 0 ]]; then
        hist_err="no commit to read"
        return
    fi
    for c in "${commits[@]}"; do
        c12="${c:0:12}"
        g log -1 --format='%an%n%ae%n%cn%n%ce%n%B' "$c" > "${scratch}/msg" 2> /dev/null \
            || { hist_err="cannot read commit ${c12}"; return; }
        new_source message "$c12" ""
        mv "${scratch}/msg" "${scratch}/src/${sid}"
        mkdir -p "${scratch}/sec/messages"
        stage_sec "$sid" "messages/${c12}.txt" || { hist_err="cannot stage commit ${c12}"; return; }
        n_messages=$((n_messages + 1))
        g log -1 --format='A%x09%ae%nC%x09%ce' "$c" 2> /dev/null | while IFS=$'\t' read -r kind email; do
            printf '%s\t%s\t%s\n' "$kind" "$c12" "$email"
        done >> "${scratch}/idrecs"
        g log -1 --format=%B "$c" 2> /dev/null | git interpret-trailers --parse 2> /dev/null \
            | /usr/bin/grep -oE '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+' | while IFS= read -r email; do
                printf 'T\t%s\t%s\n' "$c12" "$email"
            done >> "${scratch}/idrecs"
        g ls-tree -r -z --full-tree "$c" > "${scratch}/tree" 2> /dev/null || { hist_err="cannot read the tree of commit ${c12}"; return; }
        while IFS= read -r -d '' rec; do
            meta="${rec%%$'\t'*}"
            path="${rec#*$'\t'}"
            read -r _ type sha <<< "$meta"
            [[ "$type" == blob ]] || continue
            if [[ -z "${hist_path["$path"]+x}" ]]; then
                hist_path["$path"]=1
                hist_path_blob["$path"]="${c12}:${sha:0:7}"
            fi
            [[ -z "${seen_blob[$sha]+x}" ]] || continue
            seen_blob[$sha]=1
            new_source blob "$c12" "$path"
            g cat-file blob "$sha" > "${scratch}/src/${sid}" 2> /dev/null || { hist_err="cannot read object ${sha:0:7} of commit ${c12}"; return; }
            stage_sec "$sid" "${c12}/${path}" || { hist_err="cannot stage ${sha:0:7}"; return; }
            n_blobs=$((n_blobs + 1))
        done < "${scratch}/tree"
    done
    n_commits=${#commits[@]}
    # Refs and tag annotations.
    local ref otype temail ordinal=0
    g for-each-ref --format='%(refname)%09%(objecttype)%09%(taggeremail)' > "${scratch}/refs" 2> /dev/null \
        || { hist_err="git cannot list the refs"; return; }
    while IFS=$'\t' read -r ref otype temail; do
        [[ -n "$ref" ]] || continue
        ordinal=$((ordinal + 1))
        ref_names+=("$ref")
        [[ "$otype" == tag ]] || continue
        new_source tag "$ordinal" ""
        g cat-file tag "$ref" > "${scratch}/src/${sid}" 2> /dev/null || { hist_err="cannot read the tag annotation of ref #${ordinal}"; return; }
        mkdir -p "${scratch}/sec/tags"
        stage_sec "$sid" "tags/${ordinal}.txt" || { hist_err="cannot stage a tag annotation"; return; }
        n_tags=$((n_tags + 1))
        temail="${temail#<}"
        temail="${temail%>}"
        [[ -z "$temail" ]] || printf 'G\t%s\t%s\n' "$ordinal" "$temail" >> "${scratch}/idrecs"
    done < "${scratch}/refs"
    # Working tree: tracked and unignored files, as they are on disk now.
    g ls-files -z --cached --others --exclude-standard > "${scratch}/wtlist" 2> /dev/null \
        || { hist_err="git cannot list the working-tree files"; return; }
    while IFS= read -r -d '' path; do
        [[ -f "${repo}/${path}" && ! -L "${repo}/${path}" ]] || continue
        wt_paths+=("$path")
        new_source wt "" "$path"
        cp -- "${repo}/${path}" "${scratch}/src/${sid}" 2> /dev/null || { hist_err="cannot read the working-tree file #${#wt_paths[@]}"; return; }
        stage_sec "$sid" "worktree/${path}" || { hist_err="cannot stage a working-tree file"; return; }
        n_wt=$((n_wt + 1))
    done < "${scratch}/wtlist"
    if [[ "$n_commits" -lt 1 || "$n_blobs" -lt 1 || "$n_messages" -lt 1 ]]; then
        hist_err="nothing was read (commits ${n_commits}, blobs ${n_blobs}, messages ${n_messages})"
    fi
}

needs_history=0
for name in secrets forbidden-terms ai-tools terms-list-private identity; do
    is_selected "$name" && needs_history=1
done
if [[ "$needs_history" == 1 ]]; then
    collect_history
fi

# A check that needs history uses this guard first.
history_ok() {
    if [[ -n "$hist_err" ]]; then
        add_incomplete "$1" "$hist_err"
        return 1
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

# Place of a hit: describes source $1, line $2, without any term.
describe_hit() {
    local sid_="$1" line="$2" kind commit path
    {
        IFS= read -r -d '' kind
        IFS= read -r -d '' commit
        IFS= read -r -d '' path
    } < "${scratch}/meta/${sid_}"
    case "$kind" in
        wt) printf 'working-tree file %q line %s' "$path" "$line" ;;
        blob) printf 'commit %s path %q line %s' "$commit" "$path" "$line" ;;
        message)
            if [[ "$line" -le 4 ]]; then
                printf 'commit %s identity line %s' "$commit" "$line"
            else
                printf 'commit %s message line %s' "$commit" "$((line - 4))"
            fi
            ;;
        tag) printf 'annotation of ref #%s line %s' "$commit" "$line" ;;
    esac
}

# check_term_section check section
check_term_section() {
    local check="$1" section="$2" i term lower path f l rc
    history_ok "$check" || return
    if [[ -n "$terms_err" ]]; then
        add_incomplete "$check" "$terms_err"
        return
    fi
    for i in "${!terms[@]}"; do
        [[ "${term_sections[$i]}" == "$section" ]] || continue
        term="${terms[$i]}"
        lower="${term,,}"
        # Contents: the term is a fixed string, matched without case.
        (cd "${scratch}/src" && grep -rnaiFo -e "$term" -- .) > "${scratch}/hits" 2> /dev/null
        rc=$?
        if [[ "$rc" -gt 1 ]]; then
            add_incomplete "$check" "grep failed on list line ${term_lines[$i]}"
            continue
        fi
        if [[ "$rc" -eq 0 ]]; then
            while IFS=: read -r f l _; do
                f="${f#./}"
                add_finding "$check" "list line ${term_lines[$i]} at $(describe_hit "$f" "$l")"
            done < <(cut -d: -f1,2 "${scratch}/hits" | sort -u)
        fi
        # Names: working-tree paths, historical paths and ref names. The name itself
        # holds the term, so the report gives an ordinal, never the name.
        local n=0
        for path in "${wt_paths[@]}"; do
            n=$((n + 1))
            if [[ "${path,,}" == *"$lower"* ]]; then
                add_finding "$check" "list line ${term_lines[$i]} in the name of working-tree file #${n}"
            fi
        done
        for path in "${!hist_path[@]}"; do
            if [[ "${path,,}" == *"$lower"* ]]; then
                add_finding "$check" "list line ${term_lines[$i]} in a historical path (commit:blob ${hist_path_blob["$path"]})"
            fi
        done
        n=0
        for path in "${ref_names[@]}"; do
            n=$((n + 1))
            if [[ "${path,,}" == *"$lower"* ]]; then
                add_finding "$check" "list line ${term_lines[$i]} in the name of ref #${n}"
            fi
        done
    done
}

check_secrets() {
    history_ok secrets || return
    local out rc line
    if ! git -C "${scratch}/sec" init -q 2> /dev/null || ! git -C "${scratch}/sec" add -A -f 2> /dev/null; then
        add_incomplete secrets "cannot stage the history for the scan"
        return
    fi
    out="$(cd "${scratch}/sec" && bash "${script_dir}/check_no_secrets.sh" --all 2>&1)"
    rc=$?
    case "$rc" in
        0) ;;
        1)
            while IFS= read -r line; do
                if [[ "$line" =~ ^check_no_secrets:\ ([a-z-]+)\ at\ (.*)$ ]]; then
                    add_finding secrets "rule ${BASH_REMATCH[1]} at ${BASH_REMATCH[2]}"
                fi
            done <<< "$out"
            ;;
        *) add_incomplete secrets "scripts/check_no_secrets.sh exited ${rc}" ;;
    esac
}

check_forbidden_terms() { check_term_section forbidden-terms terms; }
check_ai_tools() { check_term_section ai-tools tools; }

check_terms_list_private() {
    local check=terms-list-private list_real rel base p rc
    history_ok "$check" || return
    if [[ ! -f "$terms_path" ]]; then
        add_incomplete "$check" "the list of private terms is missing"
        return
    fi
    list_real="$(cd "$(dirname "$terms_path")" && pwd -P)/$(basename "$terms_path")" \
        || { add_incomplete "$check" "cannot resolve the list path"; return; }
    if [[ "$list_real" == "${repo}/"* ]]; then
        rel="${list_real#"${repo}"/}"
        if g ls-files --error-unmatch -- "$rel" > /dev/null 2>&1; then
            add_finding "$check" "the list is tracked by git"
        fi
        g check-ignore -q -- "$rel" 2> /dev/null
        rc=$?
        case "$rc" in
            0) ;;
            1) add_finding "$check" "the list sits inside the work tree and no ignore rule covers it" ;;
            *) add_incomplete "$check" "git check-ignore failed (status ${rc})" ;;
        esac
        if [[ -n "${hist_path["$rel"]+x}" ]]; then
            add_finding "$check" "the list path appears in history (commit:blob ${hist_path_blob["$rel"]})"
        fi
    else
        base="${list_real##*/}"
        for p in "${!hist_path[@]}"; do
            if [[ "${p##*/}" == "$base" ]]; then
                add_finding "$check" "a path named like the list appears in history (commit:blob ${hist_path_blob["$p"]})"
            fi
        done
    fi
}

# reserved_address EMAIL: 0 when the address may appear in tracked text.
reserved_address() {
    local addr="${1,,}" domain
    domain="${addr#*@}"
    case "$domain" in
        example.com | example.net | example.org | *.example.com | *.example.net | *.example.org) return 0 ;;
        *.example | *.test | *.invalid | example | test | invalid) return 0 ;;
        users.noreply.github.com) return 0 ;;
    esac
    [[ "$addr" == noreply@github.com || "$addr" == git@github.com ]]
}

check_identity() {
    local check=identity kind where email cfg path l n=0
    history_ok "$check" || return
    shopt -s nocasematch
    while IFS=$'\t' read -r kind where email; do
        [[ -n "$kind" ]] || continue
        if [[ "$email" =~ $NOREPLY_REGEX ]]; then
            continue
        fi
        if [[ "$kind" == C && "${email,,}" == noreply@github.com ]]; then
            continue
        fi
        case "$kind" in
            A) add_finding "$check" "author email of commit ${where} is not a GitHub no-reply address" ;;
            C) add_finding "$check" "committer email of commit ${where} is not a GitHub no-reply address" ;;
            T) add_finding "$check" "a trailer email in commit ${where} is not a GitHub no-reply address" ;;
            G) add_finding "$check" "tagger email of ref #${where} is not a GitHub no-reply address" ;;
        esac
    done < <(sort -u "${scratch}/idrecs")
    shopt -u nocasematch
    cfg="$(g config user.email 2> /dev/null)"
    if [[ -n "$cfg" && ! "$cfg" =~ $NOREPLY_REGEX ]]; then
        add_finding "$check" "git config user.email is not a GitHub no-reply address"
    fi
    # Tracked text: no address outside the reserved domains.
    g ls-files -z > "${scratch}/tracked" 2> /dev/null || { add_incomplete "$check" "git cannot list tracked files"; return; }
    while IFS= read -r -d '' path; do
        [[ -f "${repo}/${path}" && ! -L "${repo}/${path}" ]] || continue
        while IFS=: read -r l email; do
            [[ -n "$email" ]] || continue
            reserved_address "$email" || add_finding "$check" "email address in tracked file ${path} line ${l}"
        done < <(grep -InoE -e "$EMAIL_REGEX" -- "${repo}/${path}")
        n=$((n + 1))
    done < "${scratch}/tracked"
}

check_license_headers() {
    local check=license-headers digest path
    if [[ ! -f "${repo}/LICENSE" ]]; then
        add_finding "$check" "LICENSE is missing"
    else
        digest="$(sha256sum "${repo}/LICENSE" | cut -d' ' -f1)"
        [[ "$digest" == "$LICENSE_SHA256" ]] || add_finding "$check" "LICENSE does not match the Apache-2.0 text this project ships"
    fi
    [[ -f "${repo}/NOTICE" ]] || add_finding "$check" "NOTICE is missing"
    g ls-files -z -- '*.py' '*.sh' > "${scratch}/spdx" 2> /dev/null || { add_incomplete "$check" "git cannot list tracked files"; return; }
    while IFS= read -r -d '' path; do
        [[ -f "${repo}/${path}" ]] || continue
        head -n 5 -- "${repo}/${path}" | /usr/bin/grep -qF -- "$SPDX_LINE" \
            || add_finding "$check" "no SPDX line in the first five lines of ${path}"
    done < "${scratch}/spdx"
}

# The program is a literal; nothing in it is for the shell to expand.
# shellcheck disable=SC2016
LINKS_PY='
import os, re, subprocess, sys, urllib.parse

repo = sys.argv[1]
raw = subprocess.run(["git", "-C", repo, "ls-files", "-z"], capture_output=True, check=True).stdout
paths = [p.decode("utf-8", "surrogateescape") for p in raw.split(b"\0") if p]
mds = [p for p in paths if p.lower().endswith(".md") and os.path.isfile(os.path.join(repo, p))]
FENCE = re.compile(r"^\s{0,3}(```+|~~~+)")
HEADING = re.compile(r"^\s{0,3}#{1,6}\s+(.*?)\s*#*\s*$")
ANCHOR = re.compile(r"""(?:id|name)\s*=\s*["\x27]([^"\x27]+)["\x27]""")
INLINE = re.compile(r"\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
REFDEF = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s|$)")
HTMLATTR = re.compile(r"""(?:src|href)\s*=\s*["\x27]([^"\x27]+)["\x27]""", re.I)
SRCSET = re.compile(r"""srcset\s*=\s*["\x27]([^"\x27]+)["\x27]""", re.I)

def read_lines(rel):
    with open(os.path.join(repo, rel), encoding="utf-8", errors="replace") as fh:
        return fh.read().split("\n")

def body_lines(lines):
    """Yield (number, text) outside fenced blocks, inline code removed."""
    fence = None
    for number, line in enumerate(lines, 1):
        m = FENCE.match(line)
        if m:
            marker = m.group(1)[0]
            if fence is None:
                fence = marker
            elif fence == marker:
                fence = None
            continue
        if fence is None:
            yield number, re.sub(r"`+[^`]*`+", " ", line)

def slug(text):
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text).replace("`", "")
    text = re.sub(r"[^\w\- ]", "", text.strip().lower())
    return text.replace(" ", "-")

anchor_cache = {}
def anchors(rel):
    if rel not in anchor_cache:
        found, counts = set(), {}
        for _, line in body_lines(read_lines(rel)):
            m = HEADING.match(line)
            if m:
                base = slug(m.group(1))
                n = counts.get(base, 0)
                counts[base] = n + 1
                found.add(base if n == 0 else "%s-%d" % (base, n))
            for a in ANCHOR.findall(line):
                found.add(a.lower())
        anchor_cache[rel] = found
    return anchor_cache[rel]

def emit(kind, path, line):
    sys.stdout.write("%s\x1f%s\x1f%d\0" % (kind, path, line))

for md in mds:
    for number, line in body_lines(read_lines(md)):
        targets = INLINE.findall(line) + HTMLATTR.findall(line)
        m = REFDEF.match(line)
        if m:
            targets.append(m.group(1))
        for srcset in SRCSET.findall(line):
            targets += [c.split()[0] for c in srcset.split(",") if c.split()]
        for target in targets:
            if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", target) or target.startswith("//"):
                continue
            pathpart, _, frag = target.partition("#")
            pathpart = urllib.parse.unquote(pathpart.partition("?")[0])
            frag = urllib.parse.unquote(frag)
            if not pathpart:
                dest = md
            elif pathpart.startswith("/"):
                dest = os.path.normpath(pathpart.lstrip("/"))
            else:
                dest = os.path.normpath(os.path.join(os.path.dirname(md), pathpart))
            if dest.startswith("..") or not os.path.exists(os.path.join(repo, dest)):
                emit("target", md, number)
                continue
            if frag and dest.lower().endswith(".md") and os.path.isfile(os.path.join(repo, dest)):
                if frag.lower() not in anchors(dest):
                    emit("fragment", md, number)
sys.stdout.write("done\x1f%d\x1f0\0" % len(mds))
'

check_links() {
    local check=links rec kind path line rest done_seen=0
    command -v python3 > /dev/null 2>&1 || { add_incomplete "$check" "python3 not found"; return; }
    python3 -I -c "$LINKS_PY" "$repo" > "${scratch}/links" 2> "${scratch}/links.err" \
        || { add_incomplete "$check" "the link scan crashed"; return; }
    while IFS= read -r -d '' rec; do
        kind="${rec%%$'\x1f'*}"
        rest="${rec#*$'\x1f'}"
        path="${rest%%$'\x1f'*}"
        line="${rest#*$'\x1f'}"
        case "$kind" in
            target) add_finding "$check" "broken target in ${path} line ${line}" ;;
            fragment) add_finding "$check" "broken fragment in ${path} line ${line}" ;;
            done) done_seen=1 ;;
        esac
    done < "${scratch}/links"
    [[ "$done_seen" == 1 ]] || add_incomplete "$check" "the link scan did not finish"
}

check_required_files() {
    local f
    for f in "${REQUIRED_FILES[@]}"; do
        [[ -s "${repo}/${f}" ]] || add_finding required-files "${f} is missing or empty"
    done
}

# ---------------------------------------------------------------------------
# Run, report
# ---------------------------------------------------------------------------

# A line that holds a listed term is withheld, whatever put it there.
print_report() {
    local text="$1" line low t
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        low="${line,,}"
        for t in "${terms[@]}"; do
            if [[ "$low" == *"${t,,}"* ]]; then
                line="  [line withheld: it holds a listed term]"
                break
            fi
        done
        printf '%s\n' "$line"
    done <<< "$text"
}

if [[ "$needs_history" == 1 && -z "$hist_err" ]]; then
    printf 'prepublish_audit: read %d commit(s), %d blob(s), %d message(s), %d tag annotation(s), %d working-tree file(s)\n' \
        "$n_commits" "$n_blobs" "$n_messages" "$n_tags" "$n_wt"
fi

overall=0
for check in "${selected[@]}"; do
    case "$check" in
        secrets) check_secrets ;;
        forbidden-terms) check_forbidden_terms ;;
        ai-tools) check_ai_tools ;;
        terms-list-private) check_terms_list_private ;;
        identity) check_identity ;;
        license-headers) check_license_headers ;;
        links) check_links ;;
        required-files) check_required_files ;;
    esac
    print_report "${report[$check]:-}"
    if [[ "${fcount[$check]:-0}" -gt 0 ]]; then
        printf '[FAIL] %s\n' "$check"
        overall=1
    elif [[ "${icount[$check]:-0}" -gt 0 ]]; then
        printf '[INCOMPLETE] %s\n' "$check"
        [[ "$overall" -eq 1 ]] || overall=2
    else
        printf '[PASS] %s\n' "$check"
    fi
done

case "$overall" in
    0) printf 'prepublish_audit: PASS\n' ;;
    1) printf 'prepublish_audit: FAIL\n' ;;
    *) printf 'prepublish_audit: INCOMPLETE\n' ;;
esac
exit "$overall"
