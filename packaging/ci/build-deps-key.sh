#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Marcel Ritter <marcel@linux-ng.de>
# The distribution side of a vendored build's cache key.
#
#   packaging/ci/build-deps-key.sh <debian/control> [package ...]
#
# Prints "name version" for every package named in the Build-Depends* fields (each
# alternative too), the toolchain and lintian, and the extra packages given: the
# version apt would install now (its candidate), "(none)" for a virtual or unknown
# name. Sorted, one per line. Run after apt-get update (exit 3 when apt knows none
# of them).
#
# CI hashes this into the vendored cache key (docs/packaging.md "CI"): a distribution
# update of any build dependency, such as a new Xorg video ABI in xserver-xorg-core,
# rebuilds the package instead of reusing a build made against the old one.
set -eu
[ $# -ge 1 ] || { echo "usage: $0 <debian/control> [package ...]" >&2; exit 2; }
control=$1
shift
[ -r "$control" ] || { echo "$0: cannot read $control" >&2; exit 2; }

# Build-Depends, -Arch, -Indep of the source paragraph: names only, without version
# constraints, architecture lists, build profiles and :any/:native qualifiers.
names=$(awk '
    /^$/ { exit }
    /^#/ { next }
    /^Build-Depends(-Arch|-Indep)?:/ { f = 1; sub(/^[^:]*:/, ""); print; next }
    /^[ \t]/ { if (f) print; next }
    { f = 0 }
' "$control" | sed 's/([^)]*)//g; s/\[[^]]*\]//g; s/<[^>]*>//g' | tr ',|' '\n' |
    sed 's/[[:space:]]//g; s/:[a-z]*$//' | grep -v '^$' | grep -v '\$' || true)
[ -n "$names" ] || { echo "$0: no Build-Depends in $control" >&2; exit 2; }

# shellcheck disable=SC2086  # word splitting of the name lists is intended
set -- $names build-essential gcc g++ libc6-dev binutils debhelper dpkg-dev lintian "$@"
cands=$(apt-cache policy "$@" 2>/dev/null | awk '
    /^[^ ]/ { name = $1; sub(/:$/, "", name); next }
    /^  Candidate:/ && $2 != "(none)" { print name, $2 }
')
# no candidate at all: empty package lists, and the key would never change
[ -n "$cands" ] || { echo "$0: apt knows none of the packages: run apt-get update first" >&2; exit 3; }
for n; do
    v=$(printf '%s\n' "$cands" | awk -v n="$n" '$1 == n { print $2; exit }')
    echo "$n ${v:-(none)}"
done | sort -u
