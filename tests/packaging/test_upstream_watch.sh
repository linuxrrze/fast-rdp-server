#!/bin/bash
# shellcheck disable=SC2016  # bash -c snippets take their values as arguments
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Marcel Ritter <marcel@linux-ng.de>
# third_party/upstream-watch.py against a local upstream (git repository and release
# tarballs over file://, advisories from files; no network): newest release tag
# (pre-releases and other prefixes ignored), the series on the new tarball and on the
# watched branches (clean, offset, fixed upstream, fails), url and sha256 for the bump,
# advisories by range and by patched version, exit codes, GitHub Actions output.
set -euo pipefail
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../lib.sh"
need git patch python3 tar sha256sum

# --- fixture: a copy of the script with its own sources.yml and patches
R=$T/root
mkdir -p "$R/third_party" "$R/patches/demo" "$T/adv"
cp "$REPO/third_party/upstream-watch.py" "$R/third_party/"
W=$R/third_party/upstream-watch.py
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t
export GIT_CONFIG_GLOBAL=/dev/null
unset GITHUB_ACTIONS GITHUB_STEP_SUMMARY GITHUB_TOKEN

U=$T/upstream
git init -q -b main "$U"
seq 1 20 | sed 's/^/line /' > "$U/file.txt"
release() {  # release TAG: tag HEAD and write its tarball at .../download/TAG/demo-VERSION.tar.gz
    local tag=$1 v=${1#v}
    git -C "$U" tag "$tag"
    mkdir -p "$T/dl/download/$tag"
    git -C "$U" archive --prefix="demo-$v/" -o "$T/dl/download/$tag/demo-$v.tar.gz" "$tag"
}
commit() { git -C "$U" add -A && git -C "$U" commit -qm "$1"; }
commit "1.0"
release 1.0
release v1.0
# the patches, made against 1.0
mkpatch() {  # mkpatch NAME SEDEXPR
    cp "$U/file.txt" "$T/new.txt"
    sed -i "$2" "$T/new.txt"
    (cd "$T" && diff -u --label a/file.txt --label b/file.txt "$U/file.txt" new.txt) \
        > "$R/patches/demo/$1" || true
}
mkpatch 0001-two.patch 's/^line 2$/line 2 patched/'
mkpatch 0002-twelve.patch 's/^line 12$/line 12 patched/'
mkpatch 0003-eighteen.patch 's/^line 18$/line 18 patched/'
printf '# series\n0001-two.patch\n0002-twelve.patch\n0003-eighteen.patch\n' > "$R/patches/demo/series"
# 1.1: two lines inserted at the top (0001 with offset), line 12 rewritten (0002 fails)
sed -i '1i\new a\nnew b' "$U/file.txt"
sed -i 's/^line 12$/line twelve/' "$U/file.txt"
commit "1.1"
release 1.1
git -C "$U" tag 1.2-rc1
git -C "$U" tag v9.0                 # another prefix: not a release of the unprefixed line
# branch dev: 0003 already applied upstream
git -C "$U" checkout -q -b dev
sed -i 's/^line 18$/line 18 patched/' "$U/file.txt"
commit "dev"
git -C "$U" checkout -q main

sources() {  # sources VERSION TAGPREFIX [WATCH] [PATCHES]
    cat > "$R/third_party/sources.yml" <<EOF
# test sources
demo:
  version: $1
  url: file://$T/dl/download/$2$1/demo-$1.tar.gz
  sha256: 0000000000000000000000000000000000000000000000000000000000000000
  patches: ${4-patches/demo/series}
  repo: file://$U
  watch: ${3:-}
EOF
}
uw() { env UPSTREAM_WATCH_ADVISORIES="$T/adv" "$W" "$@"; }

# --- a newer release: attention, url and sha256 for the bump, the series on it
sources 1.0 ""
expect_exit 1 "newer release: exit 1" uw
output_has "newer release: named" "release: 1\.1 is out \(pinned 1\.0\)"
output_lacks "pre-release tag ignored" "1\.2-rc1"
output_lacks "tag with another prefix ignored" "9\.0"
output_has "newer release: url with the new version" "url: file://$T/dl/download/1\.1/demo-1\.1\.tar\.gz"
sha=$(sha256sum "$T/dl/download/1.1/demo-1.1.tar.gz" | cut -d' ' -f1)
output_has "newer release: sha256 of its tarball" "sha256: $sha"
output_has "new release: 0001 with offset" "1\.1: 0001-two\.patch: applies with offset or fuzz: refresh"
output_has "new release: 0002 fails" "1\.1: 0002-twelve\.patch: does not apply"
output_has "new release: 0003 still tried after the failure" "1\.1: 0003-eighteen\.patch: applies with offset"
output_has "new release: count of clean patches" "1\.1: 0/3 clean"
output_has "ends with attention" "^attention: see above$"

# --- pinned is newest; watched branches are informational
sources 1.1 "" "main dev"
expect_exit 0 "pinned is newest, branch problems only: exit 0" uw
output_has "newest: said" "release: 1\.1 is the newest"
output_has "branch main: head shown" "main \([0-9a-f]+ [0-9-]+\)"
output_has "branch main: 0002 fails" "main .*0002-twelve\.patch: does not apply"
output_has "branch dev: 0003 fixed upstream" "dev .*0003-eighteen\.patch: applies in reverse: fixed upstream, drop it"
output_has "no advisories" "advisories: none affecting 1\.1"
output_has "ends with nothing to do" "^nothing to do$"
sources 1.1 "" "no-such-branch"
expect_exit 2 "missing watched branch: exit 2" uw
output_has "missing watched branch: says which" "no-such-branch"

# --- prefixed tags (v1.0 in the url)
sources 1.0 v
# a tag without its tarball yet is attention all the same: the release exists
expect_exit 1 "prefix v: v9.0 is newer, but has no tarball" uw
output_has "prefix v: newest v-tag found" "release: 9\.0 is out"
output_has "prefix v: missing tarball said" "release tarball not available yet"
git -C "$U" tag -d v9.0 >/dev/null
expect_exit 0 "prefix v: v1.0 is the newest v-tag" uw
output_has "prefix v: said" "release: 1\.0 is the newest"

# --- no patches: release check only, branches skipped
sources 1.1 "" "main" '""'
expect_exit 0 "no series: runs" uw
output_lacks "no series: no branch check" "main \("

# --- advisories (file per repository, as the API returns them)
sources 1.1 ""
now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
cat > "$T/adv/local_upstream.json" <<EOF
[
 {"ghsa_id": "GHSA-aaaa", "severity": "high", "summary": "in range", "published_at": "2020-01-01T00:00:00Z",
  "vulnerabilities": [{"vulnerable_version_range": ">= 1.0, < 1.2", "patched_versions": "1.2"}]},
 {"ghsa_id": "GHSA-bbbb", "severity": "low", "summary": "old line", "published_at": "2020-01-01T00:00:00Z",
  "vulnerabilities": [{"vulnerable_version_range": "< 1.1", "patched_versions": "1.1"}]},
 {"ghsa_id": "GHSA-cccc", "severity": "medium", "summary": "typo range", "published_at": "2020-01-01T00:00:00Z",
  "vulnerabilities": [{"vulnerable_version_range": "<- 1.1", "patched_versions": "1.1.1"}]},
 {"ghsa_id": "GHSA-dddd", "severity": "medium", "summary": "typo, fixed", "published_at": "2020-01-01T00:00:00Z",
  "vulnerabilities": [{"vulnerable_version_range": "<- 1.0", "patched_versions": "1.0.1"}]},
 {"ghsa_id": "GHSA-eeee", "severity": "low", "summary": "unreadable, new", "published_at": "$now",
  "vulnerabilities": [{"vulnerable_version_range": "", "patched_versions": ""}]},
 {"ghsa_id": "GHSA-ffff", "severity": "low", "summary": "unreadable, old", "published_at": "2020-01-01T00:00:00Z",
  "vulnerabilities": [{"vulnerable_version_range": "", "patched_versions": ""}]},
 {"ghsa_id": "GHSA-gggg", "severity": "high", "summary": "other major", "published_at": "2020-01-01T00:00:00Z",
  "vulnerabilities": [{"vulnerable_version_range": "?", "patched_versions": "0.9.9, 2.0.1"}]}
]
EOF
expect_exit 1 "advisory in range: exit 1" uw
output_has "advisory in range: listed" "GHSA-aaaa \(high\) affects 1\.1: in range"
output_lacks "advisory fixed before the pinned version: not listed" "GHSA-bbbb"
output_has "unreadable range, newer fix of the same line: affected" "GHSA-cccc .*affects 1\.1"
output_lacks "unreadable range, fix not newer: not listed" "GHSA-dddd"
output_has "unreadable, recent: to check" "GHSA-eeee \(low\), new, range unclear, check"
output_lacks "unreadable, old: not listed" "GHSA-ffff"
output_lacks "fixes only in other major lines, old: not listed" "GHSA-gggg"
expect_exit 1 "--days 100000: old unreadable ones listed too" uw --days 100000
output_has "--days: GHSA-ffff to check" "GHSA-ffff .*range unclear"

# --- GitHub Actions: annotations and the job summary
expect_exit 1 "GitHub Actions: runs" env GITHUB_ACTIONS=true GITHUB_STEP_SUMMARY="$T/summary" \
    UPSTREAM_WATCH_ADVISORIES="$T/adv" "$W"
output_has "GitHub Actions: attention is an error annotation" "^::error title=demo GHSA-aaaa::"
output_has "GitHub Actions: unclear advisory is a warning" "^::warning title=demo GHSA-eeee::"
check "GitHub Actions: summary written" grep -q "^## Upstream watch" "$T/summary"
check "GitHub Actions: summary ends with the verdict" bash -c 'grep -B1 "^\`\`\`$" "$1" | tail -2 | grep -q "^attention: see above$"' _ "$T/summary"

# --- advisories that cannot be read: reported, rest kept, exit 2
rm "$T/adv/local_upstream.json"
mkdir "$T/adv/local_upstream.json"
expect_exit 2 "unreadable advisories: exit 2" uw
output_has "unreadable advisories: release still checked" "release: 1\.1 is the newest"
output_has "unreadable advisories: said" "advisories: could not be read"
output_has "unreadable advisories: incomplete" "^incomplete: see above"
rmdir "$T/adv/local_upstream.json"

# --- usage
expect_exit 2 "unknown source: exit 2" uw nosuch
output_has "unknown source: named" "unknown source nosuch"
sed -i '/^  repo:/d' "$R/third_party/sources.yml"
expect_exit 2 "missing repo field: exit 2" uw
output_has "missing repo field: named" "demo lacks repo"

# --- the real sources.yml: every source has repo (and watch only with a series)
while read -r n; do
    r=$("$REPO/third_party/fetch.sh" "$n" --print repo)
    check "sources.yml: $n repo is a GitHub repository" grep -Eqx 'https://github\.com/[^/]+/[^/]+' <<<"$r"
    w=$("$REPO/third_party/fetch.sh" "$n" --print watch)
    s=$("$REPO/third_party/fetch.sh" "$n" --print patches)
    if [ -n "$w" ]; then
        check "sources.yml: $n watches branches only with a series" test -n "$s"
    fi
done < <(awk '/^[a-z]/ { sub(":", ""); print }' "$REPO/third_party/sources.yml")
finish
