#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Marcel Ritter <marcel@linux-ng.de>
# Print the upstream version for a CI build.
#   tag v1.2.3            -> 1.2.3                                       (release)
#   anything else (main)  -> <changelog version>+git<UTC commit time>.<sha7>  (CI artifacts only)
# Uses GITHUB_REF_TYPE / GITHUB_REF_NAME / GITHUB_SHA when set (GitHub Actions).
#
# A tag build becomes the GitHub release, so the tag must be the release it names: it
# equals the debian/changelog version (the roles read their version from there), and the
# commit that is checked out (HEAD) is on the release branch, FASTRDP_RELEASE_BRANCH
# (default origin/main; CI fetches it first). Anything else: exit 2, nothing is built.
set -eu
if [ "${GITHUB_REF_TYPE:-}" = tag ]; then
    v=${GITHUB_REF_NAME#v}
    # Release tags only (v1.2 / v1.2.3): pre-release tags such as v1.2.3-rc1 would
    # sort above the final release once the distro suffix is appended.
    if ! printf '%s\n' "$v" | grep -Eqx '[0-9]+(\.[0-9]+)+'; then
        echo "tag $GITHUB_REF_NAME is not a release tag v<major>.<minor>[.<patch>]" >&2
        exit 2
    fi
    cl=$(dpkg-parsechangelog -S Version)
    if [ "$v" != "$cl" ]; then
        echo "tag $GITHUB_REF_NAME does not match debian/changelog ($cl):" \
            "tag the release commit, whose changelog entry is $v" >&2
        exit 2
    fi
    branch=${FASTRDP_RELEASE_BRANCH:-origin/main}
    if ! git rev-parse -q --verify "$branch^{commit}" >/dev/null 2>&1; then
        echo "cannot check that tag $GITHUB_REF_NAME is on $branch: no such ref here" \
            "(git fetch origin main:refs/remotes/origin/main)" >&2
        exit 2
    fi
    if ! git merge-base --is-ancestor HEAD "$branch"; then
        echo "tag $GITHUB_REF_NAME ($(git rev-parse --short HEAD)) is not on $branch:" \
            "release tags are set on commits of that branch only" >&2
        exit 2
    fi
    echo "$v"
    exit 0
fi
base=$(dpkg-parsechangelog -S Version)
base=${base%%[+~]*}
sha=${GITHUB_SHA:-$(git rev-parse HEAD)}
sha=$(printf '%s' "$sha" | cut -c1-7)
ts=$(TZ=UTC git show -s --format=%cd --date=format-local:%Y%m%d%H%M%S "$sha" 2>/dev/null || date -u +%Y%m%d%H%M%S)
echo "$base+git$ts.$sha"
