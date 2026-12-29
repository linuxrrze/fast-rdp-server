#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Marcel Ritter <marcel@linux-ng.de>
# Before a GitHub release: the files the APT repository (linuxrrze/deb-repos, which
# indexes the release's .debs) and the licenses need are there.
#
#   packaging/ci/check-release-files.sh <debs-dir>
#
# <debs-dir>/<distro>/*.deb                              every binary package of a distro
# <debs-dir>/<distro>/source/<pkg>_<ver>/*.source.tar.xz corresponding source of the
#                                                        vendored packages (GPL-3.0 §6,
#                                                        make-source-archive.sh)
# Exit 1 when a distro lacks one of the packages or a vendored package lacks its source.
set -eu
[ $# -eq 1 ] || { echo "usage: $0 <debs-dir>" >&2; exit 2; }
bad=0
for cn in resolute trixie; do
    for pkg in fastrdp-broker fastrdp-freerdp3 fastrdp-proxy-module fastrdp-server \
        fastrdp-session fastrdp-webgate fastrdp-xrdp libpam-fastrdp-token; do
        set -- "$1" "$1/$cn/${pkg}"_*.deb
        if [ $# -ne 2 ] || [ ! -f "$2" ]; then
            echo "$cn: expected exactly one $pkg package" >&2
            bad=1
            continue
        fi
        case $pkg in fastrdp-freerdp3|fastrdp-xrdp) ;; *) continue ;; esac
        n=${pkg}_$(dpkg-deb -f "$2" Version)
        if [ ! -s "$1/$cn/source/$n/$n.source.tar.xz" ]; then
            echo "$cn: no corresponding source for $n (make-source-archive.sh)" >&2
            bad=1
        fi
    done
done
[ $bad = 0 ] && echo "release files complete"
exit $bad
