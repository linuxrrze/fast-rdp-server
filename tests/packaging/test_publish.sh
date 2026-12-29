#!/bin/bash
# shellcheck disable=SC2016  # bash -c snippets take their values as arguments
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Marcel Ritter <marcel@linux-ng.de>
# packaging/apt/publish.sh with a throwaway signing key and dummy packages, as CI
# runs it: stable publish, testing publish (stable carried over, shared pool files),
# next stable (stale sources/ pruned), refusals, an old tree that was tampered with
# (package, Packages, signature, path, suite) or signed with the previous key (rotation),
# vendored rebuilds, then `apt-get update` against the tree through a file: source with
# Signed-By (and a wrong key is rejected).
#
# Needs reprepro, gpg, gpgv, dpkg-deb, apt-get. No root.
set -euo pipefail
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../lib.sh"
need reprepro gpg gpgv gpgconf dpkg-deb apt-get apt-cache
PUB=$REPO/packaging/apt/publish.sh

export GNUPGHOME=$T/gnupg
trap 'gpgconf --kill all >/dev/null 2>&1 || true; rm -rf "$T"' EXIT
install -d -m 0700 "$GNUPGHOME"
# no passphrase cache: every publish below has to unlock the key itself
printf 'default-cache-ttl 0\nmax-cache-ttl 0\n' > "$GNUPGHOME/gpg-agent.conf"
genkey() {  # genkey UID PASSPHRASE -> fingerprint
    gpg --batch --pinentry-mode loopback --passphrase "$2" --quick-gen-key "$1" ed25519 sign 1d 2>/dev/null
    gpg --with-colons --list-secret-keys "$1" 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}'
}
KEY=$(genkey 'fastrdp test repository <test@example.invalid>' test-pass)
OTHER=$(genkey 'someone else <other@example.invalid>' other-pass)
export APT_SIGNING_KEY_ID=$KEY APT_SIGNING_KEY_PASSPHRASE=test-pass APT_REPO_URL=https://example.invalid/repo

mkdeb() {  # mkdeb OUTDIR NAME VERSION ARCH [rebuild]
    # One build per name and version, as in CI (one cache hit, or one run's artifact):
    # every set gets the identical file. "rebuild": another build under the same name.
    local d=$T/build/$2_$3_$4
    mkdir -p "$1"
    if [ ! -f "$d.deb" ] || [ "${5:-}" = rebuild ]; then
        mkdir -p "$d/DEBIAN" "$d/usr/share/doc/$2"
        echo "$2 $3 ${5:-}" > "$d/usr/share/doc/$2/marker"
        printf 'Package: %s\nVersion: %s\nArchitecture: %s\nSection: net\nPriority: optional\nMaintainer: Test <test@example.invalid>\nDescription: test package\n' \
            "$2" "$3" "$4" > "$d/DEBIAN/control"
        dpkg-deb --root-owner-group -Zxz --build "$d" "$d.deb" >/dev/null
    fi
    cp "$d.deb" "$1/$2_$3_$4.deb"
}
mkkeyring() {  # mkkeyring OUTDIR VERSION KEY: fastrdp-archive-keyring with KEY
    local d=$T/build/keyring_$2_$3
    mkdir -p "$d/DEBIAN" "$d/usr/share/keyrings" "$1"
    gpg --armor --export "$3" > "$d/usr/share/keyrings/fast-rdp-server-archive-keyring.asc"
    printf 'Package: fastrdp-archive-keyring\nVersion: %s\nArchitecture: all\nSection: misc\nPriority: optional\nMaintainer: Test <test@example.invalid>\nDescription: test keyring\n' \
        "$2" > "$d/DEBIAN/control"
    dpkg-deb --root-owner-group -Zxz --build "$d" "$1/fastrdp-archive-keyring_$2_all.deb" >/dev/null
}
mkset() {  # mkset DIR FASTRDP_VERSION FREERDP_VERSION [nosource-for-xrdp]
    local cn sfx
    for cn in resolute:ubuntu26.04 trixie:deb13; do
        sfx=${cn#*:} cn=${cn%:*}
        mkdeb "$1/$cn" fastrdp-broker "$2~$sfx" all
        mkkeyring "$1/$cn" "$2~$sfx" "$KEY"
        mkdeb "$1/$cn" fastrdp-freerdp3 "$3~$sfx" amd64
        mkdeb "$1/$cn" fastrdp-freerdp3-dbgsym "$3~$sfx" amd64
        # an unchanged vendored build: the identical file in every set (CI cache hit)
        mkdeb "$1/$cn" fastrdp-xrdp "0.10.6.1+xorgxrdp0.10.5-1~$sfx" amd64
        mkdir -p "$1/$cn/source/fastrdp-freerdp3_$3~$sfx" "$1/$cn/source/fastrdp-xrdp_0.10.6.1+xorgxrdp0.10.5-1~$sfx"
        echo src > "$1/$cn/source/fastrdp-freerdp3_$3~$sfx/SHA256SUMS"
        echo src > "$1/$cn/source/fastrdp-xrdp_0.10.6.1+xorgxrdp0.10.5-1~$sfx/SHA256SUMS"
        [ "${4:-}" = nosource-for-xrdp ] && rm -rf "$1/$cn/source/fastrdp-xrdp_"*
    done
    return 0
}
pkgs() {  # pkgs SITE SUITE -> "name version" lines of that suite
    local f=$1/dists/$2/main/binary-amd64/Packages
    [ -f "$f" ] || return 0
    awk '/^Package:/ {p=$2} /^Version:/ {print p, $2}' "$f" | sort
}
verify_pool() {  # every Packages entry points to a pool file with that SHA256
    local site=$1 pk f sum n=0
    for pk in "$site"/dists/*/main/binary-amd64/Packages; do
        while read -r f sum; do
            [ -f "$site/$f" ] || { echo "missing $f"; return 1; }
            [ "$(sha256sum "$site/$f" | cut -d' ' -f1)" = "$sum" ] || { echo "checksum $f"; return 1; }
            n=$((n + 1))
        done < <(awk '/^Filename:/ {f=$2} /^SHA256:/ {print f, $2}' "$pk")
    done
    [ $n -gt 0 ]
}
verify_sigs() {  # InRelease + Release.gpg of every suite, against the published key
    local site=$1 d
    for d in "$site"/dists/*/; do
        gpgv --keyring "$site/fast-rdp-server-archive-keyring.gpg" "$d/InRelease" || return 1
        gpgv --keyring "$site/fast-rdp-server-archive-keyring.gpg" "$d/Release.gpg" "$d/Release" || return 1
        grep -qx 'Hash: SHA512' "$d/InRelease" || return 1
        gpg --list-packets "$d/Release.gpg" | grep 'digest algo 10' >/dev/null || return 1   # SHA512
    done
}

# --- 1. first stable publish (no previous site)
mkset "$T/debs1" 0.2.0 3.32.2-1
expect_exit 0 "stable: publish into an empty site" "$PUB" stable "$T/debs1" "$T/none" "$T/site1"
S1=$T/site1
for cn in resolute trixie; do
    sfx=$([ $cn = trixie ] && echo deb13 || echo ubuntu26.04)
    check "stable: $cn-stable has keyring, broker, freerdp3, xrdp" test "$(pkgs "$S1" $cn-stable)" = "$(printf '%s\n' \
        "fastrdp-archive-keyring 0.2.0~$sfx" "fastrdp-broker 0.2.0~$sfx" "fastrdp-freerdp3 3.32.2-1~$sfx" \
        "fastrdp-xrdp 0.10.6.1+xorgxrdp0.10.5-1~$sfx")"
    check "stable: $cn-testing is empty" test -z "$(pkgs "$S1" $cn-testing)"
done
check "stable: no dbgsym packages in the pool" test -z "$(find "$S1/pool" -name '*dbgsym*')"
check "stable: pool files match Packages" verify_pool "$S1"
check "stable: InRelease and Release.gpg verify, SHA512" verify_sigs "$S1"
check "stable: public key exported (armored and binary)" \
    test -s "$S1/fast-rdp-server-archive-keyring.asc" -a -s "$S1/fast-rdp-server-archive-keyring.gpg"
check "stable: no secret key material published" bash -c '! grep -rlq "PRIVATE KEY" "$1"' _ "$S1"
check "stable: sources for both vendored packages per distro" test "$(find "$S1/sources" -mindepth 1 -maxdepth 1 -type d | wc -l)" = 4
check "stable: index.html names the URL and fingerprint" \
    bash -c 'grep -q "https://example.invalid/repo/fast-rdp-server-archive-keyring.asc" "$1" && grep -q "$2" "$1"' _ "$S1/index.html" "$KEY"
check "stable: .nojekyll" test -f "$S1/.nojekyll"
check "stable: keyring package under its fixed name" \
    bash -c 'dpkg-deb -f "$1" Package | grep -qx fastrdp-archive-keyring' _ "$S1/fastrdp-archive-keyring.deb"
check "stable: index.html shows the keyring bootstrap" grep -q "apt install ./fastrdp-archive-keyring.deb" "$S1/index.html"

# --- 2. testing publish from main: stable carried over unchanged
mkset "$T/debs2" 0.2.0+git20261020120000.abcdef1 3.32.3-1
cp -a "$S1" "$T/old2"
mkdir -p "$T/site2/.git" && echo keep > "$T/site2/.git/marker" && echo stale > "$T/site2/stale"
expect_exit 0 "testing: publish with stable carried over" "$PUB" testing "$T/debs2" "$T/old2" "$T/site2"
S2=$T/site2
output_has "testing: reports the carry-over" "trixie-stable: carried over"
for cn in resolute trixie; do
    check "testing: $cn-stable identical to before" test "$(pkgs "$S2" $cn-stable)" = "$(pkgs "$S1" $cn-stable)"
    check "testing: $cn-testing has the new build" \
        bash -c 'grep -q "^fastrdp-broker 0.2.0+git20261020120000.abcdef1~" <<<"$1" && grep -q "^fastrdp-freerdp3 3.32.3-1~" <<<"$1"' \
        _ "$(pkgs "$S2" $cn-testing)"
done
check "testing: the unchanged xrdp build is one pool file for both channels" \
    test "$(find "$S2/pool" -name 'fastrdp-xrdp_*deb13*' | wc -l)" = 1
check "testing: pool files match Packages" verify_pool "$S2"
check "testing: signatures verify" verify_sigs "$S2"
check "testing: sources of both FreeRDP versions kept" \
    test -d "$S2/sources/fastrdp-freerdp3_3.32.2-1~deb13" -a -d "$S2/sources/fastrdp-freerdp3_3.32.3-1~deb13"
check "testing: output dir cleaned, .git kept" test ! -e "$S2/stale" -a -f "$S2/.git/marker"

# --- 3. next stable release: 3.32.2 leaves the pool, its sources are pruned
mkset "$T/debs3" 0.3.0 3.32.3-1
cp -a "$S2" "$T/old3"
mkdir -p "$T/old3/sources/fastrdp-freerdp3_1.0-1~deb13" && echo x > "$T/old3/sources/fastrdp-freerdp3_1.0-1~deb13/SHA256SUMS"
expect_exit 0 "stable: next release" "$PUB" stable "$T/debs3" "$T/old3" "$T/site3"
S3=$T/site3
output_has "stable: pruning reported" "sources: dropped fastrdp-freerdp3_3.32.2-1~deb13"
check "stable: old FreeRDP gone from the pool" test -z "$(find "$S3/pool" -name 'fastrdp-freerdp3_3.32.2*')"
check "stable: its sources pruned" test ! -e "$S3/sources/fastrdp-freerdp3_3.32.2-1~deb13"
check "stable: stale sources from the old site pruned" test ! -e "$S3/sources/fastrdp-freerdp3_1.0-1~deb13"
check "stable: current sources kept" \
    test -d "$S3/sources/fastrdp-freerdp3_3.32.3-1~deb13" -a -d "$S3/sources/fastrdp-xrdp_0.10.6.1+xorgxrdp0.10.5-1~ubuntu26.04"
check "stable: testing still carried over" \
    test "$(pkgs "$S3" trixie-testing)" = "$(pkgs "$S2" trixie-testing)"
check "stable: pool files match Packages" verify_pool "$S3"

# --- 4. refusals
mkset "$T/debs4" 0.4.0 3.32.4-1 nosource-for-xrdp
rm -rf "$T/old4" && mkdir -p "$T/old4"
expect_exit 1 "refused: vendored package without corresponding source" "$PUB" stable "$T/debs4" "$T/old4" "$T/site4"
output_has "refusal names the package" "no corresponding source for fastrdp-xrdp_0.10.6.1"
mkdir -p "$T/debs5/resolute"
cp "$T/debs1/resolute/"*.deb "$T/debs5/resolute/"
cp -a "$T/debs1/resolute/source" "$T/debs5/resolute/"
expect_exit 1 "refused: no packages for one distro" "$PUB" stable "$T/debs5" "$T/old4" "$T/site5"
output_has "refusal names the suite" "no packages for trixie-stable"
expect_exit 2 "refused: unknown channel" "$PUB" nightly "$T/debs1" "$T/old4" "$T/site5"
cp -a "$T/debs1" "$T/debs6"
rm "$T/debs6/trixie/fastrdp-archive-keyring_"*.deb
mkkeyring "$T/debs6/trixie" 0.2.0~deb13 "$OTHER"
expect_exit 1 "refused: keyring package with another key" "$PUB" stable "$T/debs6" "$T/old4" "$T/site6"
output_has "refusal names the keyring package" "fastrdp-archive-keyring_0.2.0~deb13_all.deb has key $OTHER"
expect_exit nonzero "refused: no signing key id" env -u APT_SIGNING_KEY_ID "$PUB" stable "$T/debs1" "$T/old4" "$T/site5"
expect_exit nonzero "refused: wrong passphrase" env APT_SIGNING_KEY_PASSPHRASE=wrong "$PUB" stable "$T/debs1" "$T/old4" "$T/site5"

# --- 5. the old tree is verified before it is carried over and signed again
# Each case: a copy of the tree after step 2, changed in the stable suites, then the
# testing publish of step 2 again. Nothing may be signed.
resign() {  # resign SITE SUITE KEY PASSPHRASE: Release from the current Packages, signed with KEY
    local d=$1/dists/$2 f
    f=$d/main/binary-amd64/Packages
    {
        sed -n '/^SHA256:/q; p' "$d/Release"
        echo "SHA256:"
        printf ' %s %s main/binary-amd64/Packages\n' "$(sha256sum < "$f" | cut -d' ' -f1)" "$(stat -c %s "$f")"
    } > "$d/Release.new"
    mv "$d/Release.new" "$d/Release"
    gpg --batch --yes --pinentry-mode loopback --passphrase "$4" --local-user "$3" --digest-algo SHA512 \
        --clearsign --output "$d/InRelease" "$d/Release" 2>/dev/null
}
tampered() {  # tampered NAME DESC MESSAGE: publish against $T/old-NAME must be refused with MESSAGE
    expect_exit 1 "old tree: $2 refused" "$PUB" testing "$T/debs2" "$T/old-$1" "$T/site-$1"
    output_has "old tree: $2 named" "$3"
    check "old tree: $2: nothing signed" bash -c '! find "$1" -name InRelease -o -name Release.gpg | grep -q .' _ "$T/site-$1"
}
BROKER=pool/main/f/fastrdp-broker/fastrdp-broker_0.2.0~deb13_all.deb
check "old tree: the package the cases change is in the stable suite" \
    grep -qx "Filename: $BROKER" "$S2/dists/trixie-stable/main/binary-amd64/Packages"

cp -a "$S2" "$T/old-deb"
mkdeb "$T/evil" fastrdp-broker 0.2.0~deb13 all rebuild
cp "$T/evil/fastrdp-broker_0.2.0~deb13_all.deb" "$T/old-deb/$BROKER"
tampered deb "a replaced package" "trixie-stable: $BROKER does not have the SHA256 of Packages"

# ... and Packages adjusted to it: the signed Release no longer matches
cp -a "$T/old-deb" "$T/old-packages"
sed -i "s/^SHA256: $(sha256sum < "$S2/$BROKER" | cut -d' ' -f1)\$/SHA256: $(sha256sum < "$T/old-packages/$BROKER" | cut -d' ' -f1)/" \
    "$T/old-packages/dists/trixie-stable/main/binary-amd64/Packages"
tampered packages "a changed Packages file" "trixie-stable: Packages does not have the SHA256 of the signed Release"

# ... and Release adjusted and signed again, with a key that is not the signing key
cp -a "$T/old-packages" "$T/old-otherkey"
resign "$T/old-otherkey" trixie-stable "$OTHER" other-pass
tampered otherkey "a suite signed with another key" "trixie-stable: InRelease is not signed by the signing key"

cp -a "$S2" "$T/old-unsigned"
sed -i '/^-----BEGIN PGP SIGNATURE-----$/,$d' "$T/old-unsigned/dists/resolute-stable/InRelease"
tampered unsigned "an InRelease without signature" "resolute-stable: InRelease is not signed by the signing key"

cp -a "$S2" "$T/old-noinrelease"
rm "$T/old-noinrelease/dists/trixie-stable/InRelease"
tampered noinrelease "a suite without InRelease" "trixie-stable: no InRelease"

# a validly signed suite under another suite's name
cp -a "$S2" "$T/old-swap"
rm -rf "$T/old-swap/dists/trixie-stable"
cp -a "$T/old-swap/dists/trixie-testing" "$T/old-swap/dists/trixie-stable"
tampered swap "another suite's signed tree" "trixie-stable: the signed Release is for another suite"

# file names are only taken below pool/, even from a Packages file the signing key signed
n=path0
for bad in "../outside.deb" "pool/../../outside.deb" "/etc/passwd"; do
    n=path$((${n#path} + 1))
    cp -a "$S2" "$T/old-$n"
    cp "$S2/$BROKER" "$T/outside.deb"
    sed -i "s|^Filename: $BROKER\$|Filename: $bad|" "$T/old-$n/dists/trixie-stable/main/binary-amd64/Packages"
    resign "$T/old-$n" trixie-stable "$KEY" test-pass
    tampered "$n" "a package path outside pool/ ($bad)" "trixie-stable: package file $bad is not"
done

cp -a "$S2" "$T/old-nohash"
sed -i '/^SHA256: /d' "$T/old-nohash/dists/trixie-stable/main/binary-amd64/Packages"
resign "$T/old-nohash" trixie-stable "$KEY" test-pass
tampered nohash "a Packages file without SHA256 fields" "trixie-stable: pool/.* does not have the SHA256 of Packages"

# Signing-key rotation: the old tree is signed with the previous key, named in
# APT_PREVIOUS_KEYS (armored or binary); without it the publish is refused.
cp -a "$S2" "$T/old-rotation"
for cn in resolute-stable trixie-stable resolute-testing trixie-testing; do
    resign "$T/old-rotation" $cn "$OTHER" other-pass
done
gpg --armor --export "$OTHER" > "$T/previous.asc"
gpg --export "$OTHER" > "$T/previous.gpg"
tampered rotation "a tree signed with the previous key, without APT_PREVIOUS_KEYS" "InRelease is not signed by the signing key \(key rotation: APT_PREVIOUS_KEYS\)"
expect_exit 0 "rotation: previous key in APT_PREVIOUS_KEYS (armored)" \
    env APT_PREVIOUS_KEYS="$T/previous.asc" "$PUB" testing "$T/debs2" "$T/old-rotation" "$T/site-rot1"
check "rotation: stable carried over" test "$(pkgs "$T/site-rot1" trixie-stable)" = "$(pkgs "$S2" trixie-stable)"
check "rotation: every suite signed with the signing key again" verify_sigs "$T/site-rot1"
check "rotation: only the signing key is published" \
    test "$(gpg --show-keys --with-colons "$T/site-rot1/fast-rdp-server-archive-keyring.asc" | grep -c '^pub:')" = 1
expect_exit 0 "rotation: previous key in APT_PREVIOUS_KEYS (binary)" \
    env APT_PREVIOUS_KEYS="$T/previous.gpg" "$PUB" testing "$T/debs2" "$T/old-rotation" "$T/site-rot2"
expect_exit 1 "rotation: a missing APT_PREVIOUS_KEYS file is an error" \
    env APT_PREVIOUS_KEYS="$T/nothing.asc" "$PUB" testing "$T/debs2" "$S2" "$T/site-rot3"
# the previous key does not make the tampered trees acceptable
expect_exit 1 "rotation: a replaced package is still refused" \
    env APT_PREVIOUS_KEYS="$T/previous.asc" "$PUB" testing "$T/debs2" "$T/old-deb" "$T/site-rot4"

# --- 6. vendored rebuilds (docs/packaging.md "Versions")
# Another build under the name and version the other channel has published: refused.
cp -a "$T/debs3" "$T/debs7"
mkdeb "$T/debs7/trixie" fastrdp-freerdp3 3.32.3-1~deb13 amd64 rebuild
expect_exit 1 "rebuild: same name and version, other content refused" "$PUB" stable "$T/debs7" "$S2" "$T/site7"
output_has "rebuild: names the file" "trixie-testing: pool/main/f/fastrdp-freerdp3/fastrdp-freerdp3_3.32.3-1~deb13_amd64.deb of the new build differs"
check "rebuild: nothing signed" bash -c '! find "$1" -name InRelease | grep -q .' _ "$T/site7"
# With its build time (set-version.sh <build>) the rebuild is a newer version next to the
# earlier build, each with its source.
mkset "$T/debs8" 0.3.0 3.32.3-1+build20270105060000
expect_exit 0 "rebuild: +build<time> version published next to the earlier build" "$PUB" stable "$T/debs8" "$S2" "$T/site8"
check "rebuild: stable has the rebuild, testing the earlier build" \
    bash -c 'grep -qx "fastrdp-freerdp3 3.32.3-1+build20270105060000~deb13" <<<"$1" && grep -qx "fastrdp-freerdp3 3.32.3-1~deb13" <<<"$2"' \
    _ "$(pkgs "$T/site8" trixie-stable)" "$(pkgs "$T/site8" trixie-testing)"
check "rebuild: sources of both builds" \
    test -d "$T/site8/sources/fastrdp-freerdp3_3.32.3-1+build20270105060000~deb13" -a -d "$T/site8/sources/fastrdp-freerdp3_3.32.3-1~deb13"
check "rebuild: pool files match Packages" verify_pool "$T/site8"
check "rebuild: apt sorts the rebuild above the earlier build" \
    dpkg --compare-versions "3.32.3-1+build20270105060000~deb13" gt "3.32.3-1~deb13"

# --- 7. apt-get update against the published tree (file: source, Signed-By)
aptconf() {  # aptconf NAME KEYFILE -> private apt configuration using only KEYFILE
    local a=$T/apt-$1
    mkdir -p "$a/state/lists/partial" "$a/cache/archives/partial" "$a/sources" "$a/parts" "$a/trusted" "$a/prefs"
    : > "$a/status"
    cat > "$a/apt.conf" <<EOF
Dir::State "$a/state";
Dir::State::status "$a/status";
Dir::Cache "$a/cache";
Dir::Etc::SourceList "/dev/null";
Dir::Etc::SourceParts "$a/sources";
Dir::Etc::Parts "$a/parts";
Dir::Etc::Trusted "/dev/null";
Dir::Etc::TrustedParts "$a/trusted";
Dir::Etc::PreferencesParts "$a/prefs";
Debug::NoLocking "true";
APT::Sandbox::User "root";
APT::Architecture "amd64";
APT::Architectures { "amd64"; };
EOF
    printf 'Types: deb\nURIs: file:%s\nSuites: trixie-stable trixie-testing\nComponents: main\nArchitectures: amd64\nSigned-By: %s\n' \
        "$S3" "$2" > "$a/sources/fast-rdp-server.sources"
    echo "$a/apt.conf"
}
GOOD=$(aptconf good "$S3/fast-rdp-server-archive-keyring.asc")
expect_exit 0 "apt: update with Signed-By the published key" env APT_CONFIG="$GOOD" apt-get update
output_lacks "apt: no warnings or errors" "^(W|E|Err):"
check "apt: stable version visible" \
    bash -c 'APT_CONFIG=$1 apt-cache policy fastrdp-broker | grep -q "0.3.0~deb13"' _ "$GOOD"
check "apt: testing version visible" \
    bash -c 'APT_CONFIG=$1 apt-cache policy fastrdp-broker | grep -q "0.2.0+git20261020120000.abcdef1~deb13"' _ "$GOOD"
mkdir -p "$T/dl"
check "apt: download verifies the pool file" in_dir "$T/dl" env APT_CONFIG="$GOOD" apt-get download fastrdp-freerdp3=3.32.3-1~deb13
gpg --armor --export "$OTHER" > "$T/other.asc"
BAD=$(aptconf bad "$T/other.asc")
expect_exit nonzero "apt: update with another key in Signed-By fails" env APT_CONFIG="$BAD" apt-get update
finish
