#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Guard test for scripts/docs.sh: the documentation build checks the Markdown links before
# it builds, checks the links of the built site after, and downloads mdBook only when the
# archive matches the pinned SHA-256.
#
# Each case builds a throwaway repository that holds a copy of the two scripts, a one-page
# book and a stub `mdbook` that records its arguments and writes a site. No case touches the
# network: the download case points the script at a local directory.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 2
source ../../scripts/lib/guard_lib.sh

# repo_new: a fresh repository in $r with the scripts, a clean one-page book and a stub mdbook.
repo_new() {
    r="$(mktemp -d "${guard_work}/docs.XXXXXX")" || exit 2
    mkdir -p "$r/scripts" "$r/docs" "$r/stub"
    cp "$guard_repo/scripts/docs.sh" "$guard_repo/scripts/check_docs_links.py" "$r/scripts/"
    printf '# Home\n\nSee [the guide](guide.md).\n' > "$r/docs/introduction.md"
    printf '# Guide\n\nBack to [home](introduction.md).\n' > "$r/docs/guide.md"
    printf '# Summary\n\n- [Home](introduction.md)\n- [Guide](guide.md)\n' > "$r/docs/SUMMARY.md"
    printf '[book]\nsrc = "docs"\n' > "$r/book.toml"
    # The stub writes the site that a real build would write, and logs how it was called.
    cat > "$r/stub/mdbook" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$STUB_LOG"
if [[ "${1:-}" == "--version" ]]; then
    printf 'mdbook v0.5.4\n'
    exit 0
fi
if [[ "${1:-}" == "build" ]]; then
    mkdir -p book
    printf '<a href="guide.html">g</a><h1 id="top">Home</h1>' > book/introduction.html
    printf '<a href="%s">h</a>' "${STUB_LINK:-introduction.html#top}" > book/guide.html
fi
STUB
    chmod +x "$r/stub/mdbook"
    : > "$r/stub.log"
}

# docs ARGS...: run scripts/docs.sh in $r with the stub as mdbook. Sets $out and $rc.
docs() {
    out="$(cd "$r" && MDBOOK="$r/stub/mdbook" STUB_LOG="$r/stub.log" bash scripts/docs.sh "$@" 2>&1)"
    rc=$?
}

# ---- the arguments ------------------------------------------------------------------

repo_new
docs --help
assert_rc_zero "$rc" '--help: exits 0'
assert_has "$out" 'Usage: scripts/docs.sh' '--help: prints the usage line'

docs
assert_rc_eq "$rc" 2 'no argument: exits 2'
assert_has "$out" 'Usage: scripts/docs.sh' 'no argument: prints the usage line'

docs frobnicate
assert_rc_eq "$rc" 2 'an unknown subcommand: exits 2'
assert_has "$out" 'frobnicate' 'an unknown subcommand: names it'

docs build extra
assert_rc_eq "$rc" 2 'an extra argument: exits 2'

# ---- build --------------------------------------------------------------------------

repo_new
docs build
assert_rc_zero "$rc" 'build of a clean book: exits 0'
assert_has "$(cat "$r/stub.log")" 'build' 'build of a clean book: runs mdbook build'
assert_has "$out" 'check_docs_links: OK' 'build of a clean book: reports the link check'
assert_count "$out" 'check_docs_links: OK' 2 'build of a clean book: checks the Markdown and the site'

# A broken Markdown link stops the build before mdbook starts.
repo_new
printf '# Guide\n\nSee [gone](missing.md).\n' > "$r/docs/guide.md"
docs build
assert_rc_eq "$rc" 1 'a broken Markdown link: exits 1'
assert_has "$out" 'missing.md' 'a broken Markdown link: names the target'
assert_lacks "$(cat "$r/stub.log")" 'build' 'a broken Markdown link: mdbook never ran'

# A broken link in the built site fails the build after mdbook ran.
repo_new
out="$(cd "$r" && MDBOOK="$r/stub/mdbook" STUB_LOG="$r/stub.log" STUB_LINK='gone.html' bash scripts/docs.sh build 2>&1)"
rc=$?
assert_rc_eq "$rc" 1 'a broken link in the site: exits 1'
assert_has "$out" 'gone.html' 'a broken link in the site: names the target'
assert_has "$(cat "$r/stub.log")" 'build' 'a broken link in the site: mdbook ran first'

# A build that writes no site is refused, not passed.
repo_new
cat > "$r/stub/mdbook" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$STUB_LOG"
[[ "${1:-}" == "--version" ]] && printf 'mdbook v0.5.4\n'
exit 0
STUB
docs build
assert_rc_eq "$rc" 1 'a build that writes no site: exits 1'
assert_has "$out" 'does not exist' 'a build that writes no site: says the site is missing'

# A page left over from an earlier build cannot make a build that wrote nothing pass.
repo_new
mkdir -p "$r/book"
printf '<h1 id="top">stale</h1><a href="#top">up</a>' > "$r/book/introduction.html"
cat > "$r/stub/mdbook" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$STUB_LOG"
[[ "${1:-}" == "--version" ]] && printf 'mdbook v0.5.4\n'
exit 0
STUB
docs build
assert_rc_eq "$rc" 1 'a stale site and a build that writes nothing: exits 1'

# A failing mdbook fails the build.
repo_new
cat > "$r/stub/mdbook" <<'STUB'
#!/usr/bin/env bash
[[ "${1:-}" == "--version" ]] && { printf 'mdbook v0.5.4\n'; exit 0; }
exit 7
STUB
docs build
assert_rc_eq "$rc" 7 'a failing mdbook: its status comes through'

# ---- serve --------------------------------------------------------------------------

repo_new
docs serve
assert_rc_zero "$rc" 'serve: exits 0 when mdbook does'
assert_has "$(cat "$r/stub.log")" 'serve' 'serve: runs mdbook serve'
assert_lacks "$(cat "$r/stub.log")" 'build' 'serve: does not build'

repo_new
printf '# Guide\n\nSee [gone](missing.md).\n' > "$r/docs/guide.md"
docs serve
assert_rc_eq "$rc" 1 'serve with a broken Markdown link: exits 1'
assert_lacks "$(cat "$r/stub.log")" 'serve' 'serve with a broken Markdown link: mdbook never ran'

# ---- which mdbook runs --------------------------------------------------------------

# An mdbook on PATH is used when it reports the pinned version.
repo_new
out="$(cd "$r" && env -u MDBOOK PATH="$r/stub:/usr/bin:/bin" STUB_LOG="$r/stub.log" bash scripts/docs.sh build 2>&1)"
rc=$?
assert_rc_zero "$rc" 'an mdbook of the pinned version on PATH: exits 0'
assert_has "$(cat "$r/stub.log")" 'build' 'an mdbook of the pinned version on PATH: it ran'

# ---- the download -------------------------------------------------------------------

# No mdbook on PATH and none supplied: the script fetches the pinned archive. Here the base
# URL is a local directory that holds an archive with the wrong content.
if [[ "$(uname -s)-$(uname -m)" == "Linux-x86_64" ]]; then
    repo_new
    mirror="$(mktemp -d "${guard_work}/mirror.XXXXXX")"
    printf 'not mdbook\n' > "$mirror/mdbook"
    tar -czf "$mirror/mdbook-v0.5.4-x86_64-unknown-linux-gnu.tar.gz" -C "$mirror" mdbook
    out="$(cd "$r" && env -u MDBOOK PATH=/usr/bin:/bin APTS_MDBOOK_BASE_URL="file://$mirror" bash scripts/docs.sh build 2>&1)"
    rc=$?
    assert_rc_eq "$rc" 1 'an archive that fails the checksum: exits 1'
    assert_has "$out" 'checksum' 'an archive that fails the checksum: says so'
    if [[ -e "$r/.tools/mdbook-0.5.4/mdbook" ]]; then
        guard_not_ok 'an archive that fails the checksum: nothing is extracted' "found $r/.tools/mdbook-0.5.4/mdbook"
    else
        guard_ok 'an archive that fails the checksum: nothing is extracted'
    fi
fi

# An archive that matches the pin is unpacked once, run, and reused without another download.
# The throwaway copy of the script gets the digest of the test archive in place of the real pin.
if [[ "$(uname -s)-$(uname -m)" == "Linux-x86_64" ]]; then
    repo_new
    mirror="$(mktemp -d "${guard_work}/mirror.XXXXXX")"
    cp "$r/stub/mdbook" "$mirror/mdbook"
    tar -czf "$mirror/mdbook-v0.5.4-x86_64-unknown-linux-gnu.tar.gz" -C "$mirror" mdbook
    digest="$(sha256sum "$mirror/mdbook-v0.5.4-x86_64-unknown-linux-gnu.tar.gz" | cut -d' ' -f1)"
    sed -i "s/^MDBOOK_SHA256=.*/MDBOOK_SHA256=\"$digest\"/" "$r/scripts/docs.sh"
    run_pinned() {
        out="$(cd "$r" && env -u MDBOOK PATH=/usr/bin:/bin STUB_LOG="$r/stub.log" APTS_MDBOOK_BASE_URL="$1" bash scripts/docs.sh build 2>&1)"
        rc=$?
    }
    run_pinned "file://$mirror"
    assert_rc_zero "$rc" 'an archive that matches the pin: exits 0'
    assert_has "$out" 'downloading mdbook 0.5.4' 'an archive that matches the pin: downloads it'
    if [[ -x "$r/.tools/mdbook-0.5.4/mdbook" ]]; then
        guard_ok 'an archive that matches the pin: unpacks it under .tools'
    else
        guard_not_ok 'an archive that matches the pin: unpacks it under .tools' "no $r/.tools/mdbook-0.5.4/mdbook"
    fi
    assert_has "$(cat "$r/stub.log")" 'build' 'an archive that matches the pin: the unpacked mdbook built the site'
    : > "$r/stub.log"
    run_pinned "file://$mirror/gone"
    assert_rc_zero "$rc" 'a second run: exits 0 without the mirror'
    assert_lacks "$out" 'downloading' 'a second run: does not download again'
    assert_has "$(cat "$r/stub.log")" 'build' 'a second run: builds with the unpacked mdbook'

    # A download that fails leaves nothing behind, and the script says why.
    repo_new
    run_pinned "file://$mirror/gone"
    assert_rc_eq "$rc" 1 'an unreachable mirror: exits 1'
    assert_has "$out" 'cannot download' 'an unreachable mirror: says so'
fi

# An mdbook on PATH of another version is not used: the script goes to the download.
if [[ "$(uname -s)-$(uname -m)" == "Linux-x86_64" ]]; then
    repo_new
    mkdir -p "$r/old"
    printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$*" >> "$STUB_LOG"\n[[ "${1:-}" == "--version" ]] && printf "mdbook v0.4.40\\n"\nexit 0\n' > "$r/old/mdbook"
    chmod +x "$r/old/mdbook"
    mirror="$(mktemp -d "${guard_work}/mirror.XXXXXX")"
    printf 'not mdbook\n' > "$mirror/mdbook"
    tar -czf "$mirror/mdbook-v0.5.4-x86_64-unknown-linux-gnu.tar.gz" -C "$mirror" mdbook
    out="$(cd "$r" && env -u MDBOOK PATH="$r/old:/usr/bin:/bin" STUB_LOG="$r/stub.log" APTS_MDBOOK_BASE_URL="file://$mirror" bash scripts/docs.sh build 2>&1)"
    rc=$?
    assert_rc_eq "$rc" 1 'an mdbook of another version on PATH: exits 1 at the download'
    assert_has "$out" 'checksum' 'an mdbook of another version on PATH: the download ran'
    assert_lacks "$(cat "$r/stub.log")" 'build' 'an mdbook of another version on PATH: it never built'
fi

guard_done
