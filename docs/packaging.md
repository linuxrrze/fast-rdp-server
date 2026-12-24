# Packaging and APT repository

fastrdp is packaged for **Ubuntu 26.04 (resolute)** and **Debian 13 (trixie)**.
GitHub Actions (`.github/workflows/packages.yml`) builds the packages and publishes
a signed APT repository on GitHub Pages.

## Packages

| Source package | Binary package | Contents |
|---|---|---|
| `fast-rdp-server` (`debian/`) | `fastrdp-broker` | `/usr/lib/fastrdp/python/fastrdp_broker`, `/usr/sbin/fastrdp-brokerd`, `/usr/sbin/fastrdpctl`, `fastrdp-brokerd.service`, `/etc/pam.d/fastrdp`, `/etc/pam.d/fastrdp-tgt`, `/etc/fastrdp/`, example `broker.toml`, default `/etc/fastrdp/broker.toml` (fastrdp-defaults, below); group `_fastrdp-broker`; `/usr/sbin/fastrdp-defaults`, `/usr/sbin/fastrdp-check-host` (`tests/smoke/check-host.sh`); TERMSRV keytab helpers `/usr/sbin/fastrdp-termsrv-check` and `/usr/sbin/fastrdp-termsrv-keytab` (`broker/sbin/`), their settings `/etc/fastrdp/termsrv.conf` (conffile, all commented out), `fastrdp-termsrv-keytab.path` + `.service` (AD machine-password rotation) |
| | `fastrdp-proxy-module` | `/opt/fastrdp/lib/freerdp3/proxy/libproxy-fastrdp-plugin.so`, `fastrdp-proxy.service` (runs `/opt/fastrdp/bin/freerdp-proxy`; a missing front certificate is created first, `/usr/sbin/fastrdp-front-cert`); user `_fastrdp-proxy`; default `/etc/fastrdp/proxy.ini` |
| | `libpam-fastrdp-token` | `/usr/lib/<triplet>/security/pam_fastrdp_token.so` |
| | `fastrdp-session` | `/usr/libexec/fastrdp/*` (startwm.sh, session-plasma, kwin-wayland-launch, wlroots-in-x, clipboard-bridge), `fastrdp-plasma@.service`, `/etc/pam.d/fastrdp-session`, KWin user drop-in in `/usr/lib/systemd/user/plasma-kwin_wayland.service.d/fastrdp.conf`, `/usr/share/xsessions/fastrdp-{sway,labwc,wayfire}.desktop`, the token-only xrdp PAM stack in `/usr/share/fastrdp-session/pam.d/xrdp-sesman`; with `fastrdp-xrdp` (dpkg trigger) fastrdp's xrdp site configuration in place of upstream's |
| | `fastrdp-server` | the whole host: depends on every package of a server and the base packages, recommends the directory packages; `fastrdp-firewall.service` (enabled; loads `/etc/nftables.d/fastrdp.nft`); `/usr/lib/sysctl.d/{60-fastrdp,61-fastrdp-tcp}.conf`, `/usr/lib/modules-load.d/fastrdp-bbr.conf`, resource-limit drop-ins in `/usr/lib/systemd/system/*.d/50-fastrdp.conf`, `/usr/share/polkit-1/rules.d/40-fastrdp-power.rules`; defaults `/etc/nftables.d/fastrdp.nft`, `/etc/krb5.conf.d/fastrdp`, `/etc/sssd/conf.d/50-fastrdp.conf` (with sssd, dpkg trigger) |
| | `fastrdp-archive-keyring` | the repository key `/usr/share/keyrings/fast-rdp-server-archive-keyring.asc` (`packaging/apt/`); `postinst` adds `/etc/apt/sources.list.d/fast-rdp-server.sources` (`<codename>-stable`) unless a source names the repository |
| | `fastrdp-webgate` | `/usr/lib/fastrdp/python/fastrdp_webgate`, `fastrdp-webgate.service`, example `webgate.toml`; user `_fastrdp-web`; depends on `python3-cryptography` |
| `fastrdp-freerdp3` (`packaging/freerdp/debian/`) | `fastrdp-freerdp3` | fastrdp's FreeRDP build under `/opt/fastrdp`: libraries, `freerdp-proxy`, the `xfreerdp` client (H.264 via FFmpeg), headers and pkg-config files |
| `fastrdp-xrdp` (`packaging/xrdp/debian/`) | `fastrdp-xrdp` | patched xrdp + xorgxrdp (prefix `/usr`, config in `/etc/xrdp`); `Conflicts/Replaces/Provides: xrdp, xorgxrdp`; user `xrdp`; upstream's versions of the site configuration in `/usr/share/fastrdp-xrdp/default-config/` (below) |

The paths, users and modes are the ones the Ansible roles create; differences:

- Files a role copies to `/etc/systemd/system`, `/etc/systemd/user` or
  `/usr/local/sbin` are in `/usr/lib/systemd/...` and `/usr/sbin` in the
  packages (Debian policy). In `apt` mode the roles delete those copies from
  earlier `build` runs so they do not shadow the packaged files.
- Users and groups come from `sysusers.d` (`dh_installsysusers`), with the
  same attributes as the roles (system account, `/nonexistent`, `nologin`).
- All daemons (`fastrdp-brokerd`, `fastrdp-proxy`, `fastrdp-webgate`, `xrdp`,
  `xrdp-sesman`) are installed **disabled and stopped**: they need a site
  (domain join, TERMSRV keytab, desktops) first, and stock `xrdp.ini` would listen on
  3389 on all addresses until fastrdp's replaces it. The roles enable them; without
  Ansible, see [manual-setup.md](manual-setup.md). Only `fastrdp-firewall.service`
  (`fastrdp-server`) is enabled and started at once: it protects the back-end ports.
- **Default configuration (fastrdp-defaults).** The packages ship the configuration the
  roles write with their defaults, rendered from the role templates into
  `packaging/defaults/<package>/` by `make defaults` (`packaging/defaults/render.yml`;
  `test-ansible` fails when the committed files are outdated). Files in `/etc` are no
  conffiles, for the reason below: `/usr/sbin/fastrdp-defaults` (`broker/sbin/`), called
  by the package scripts, installs them as listed in `/usr/share/<package>/defaults.list`
  (`packaging/defaults/<package>.list`) where a file is missing, unchanged since it last
  installed it (checksums in `/var/lib/fastrdp/defaults/`) or upstream's default, and
  otherwise leaves the file alone and names the new version once. Purge removes the
  unchanged ones. Files a role writes (with the Ansible `apt` method) are therefore kept.
  Host-wide settings of `fastrdp-server` live in `/usr/lib` and `/usr/share/polkit-1`
  instead, overridden by the same name in `/etc`.
- The X session entries of all three wlroots desktops are installed (the role
  installs only the selected ones).
- `fastrdp-xrdp` creates the loopback TLS key/certificate and `rsakeys.ini` in
  its `postinst` if they are missing (the same commands as the role); they are
  never shipped in the package and are removed on purge (see below for the exception).
- **xrdp site configuration is not a conffile.** The xrdp role (or the admin) writes
  `/etc/xrdp/{xrdp.ini,sesman.ini,gfx.toml,startwm.sh}`, `/etc/X11/xrdp/xorg.conf`
  and `/etc/pam.d/xrdp-sesman`. xrdp 0.10 has no include or drop-in directory for
  them (`gfx.toml` and the `sesman.ini` that xrdp itself reads are fixed to
  `/etc/xrdp`), so as conffiles every upstream change would make dpkg ask on
  upgrade (and `unattended-upgrades` skip the package). `third_party/build-xrdp.sh`
  therefore installs upstream's versions to
  `/usr/share/fastrdp-xrdp/default-config/<path>` and never overwrites existing
  files, in the package and in the Ansible `build` path alike; `postinst` copies a
  default only where the file is missing, and purge removes the files. Not when the
  distribution's `xrdp` or `xorgxrdp` is installed by then (it replaced `fastrdp-xrdp`
  and uses `/etc/xrdp`), and never a file that another package owns.
  `fastrdp-session` then replaces those copies with fastrdp's versions
  (fastrdp-defaults, `also=` upstream's file) in either installation order. Upgrading from
  `0.10.6.1+xorgxrdp0.10.5-1`, where they were conffiles: dpkg keeps them as obsolete
  conffiles, without asking. The other `/etc/xrdp` files (keymaps, `reconnectwm.sh`,
  `pulse/`, ...) stay conffiles; fastrdp does not change them.
- The TERMSRV keytab helpers of `fastrdp-broker` read `/etc/fastrdp/termsrv.conf`
  (`KEY=VALUE`), the environment and options instead of role variables, so package and
  `build` copies are the same files (`build`: `/usr/local/sbin`, units in
  `/etc/systemd/system` pointing there).

The Python code is installed into the private directory `/usr/lib/fastrdp/python`
(exactly as the roles do; the units set `PYTHONPATH`) and byte-compiled by
`dh_python3`. Both daemons are standard-library only, except the webgate's use of
`python3-cryptography`.

## Vendored dependencies (policy)

fastrdp ships its **own patched builds** of FreeRDP and of xrdp/xorgxrdp instead
of the distribution ones, because it needs fixes that are not in a release yet
(the patches are meant to go upstream; once they are in a release that the
distributions ship, the vendored package can be dropped again).
The policy itself is in [vendoring.md](vendoring.md); for packaging it means:

- **Where the inputs live.** `third_party/sources.yml` lists, per dependency,
  version, URL, sha256 and patch series; the patches are in `patches/<name>/`
  (`series` file + `*.patch`). `third_party/fetch.sh <name> <dir>` downloads,
  verifies and patches; `third_party/build-freerdp.sh` and
  `third_party/build-xrdp.sh` build. The Ansible build path, the packages and CI
  all use these same files, so the patch set cannot diverge.
  - `patches/freerdp/`: PKCS#11 slot-id fix (smartcard logon).
  - `patches/xrdp/`: FFmpeg H.264 encoder (VA-API, NVENC, QSV).
  - `patches/krb5/`: **reference only**. MIT Kerberos is *not* vendored and
    there is no krb5 package; the distribution's krb5 is used.
- **Why FreeRDP goes to `/opt/fastrdp`.** gnome-remote-desktop and KRdp (GNOME
  and Plasma back ends) link against the distribution's `freerdp3`, and they keep
  doing so. A second FreeRDP with the same sonames in `/usr/lib` would replace
  or clash with it. Under `/opt/fastrdp` (own library directory, `DT_RPATH
  $ORIGIN/../lib`, own plugin directory and own pkg-config files) both coexist:
  only `freerdp-proxy` and the fastrdp proxy module use fastrdp's build. This
  is why `fastrdp-freerdp3` and `fastrdp-proxy-module` carry a lintian override
  for `dir-or-file-in-opt`.
- **Why `fastrdp-xrdp` conflicts with `xrdp`/`xorgxrdp`.** xrdp is not a library
  that two versions of could share: same daemons, ports, `/etc/xrdp`, PAM
  service and Xorg driver. fastrdp's build replaces the distribution package
  (`Conflicts` + `Replaces`) and `Provides: xrdp (= <version>), xorgxrdp (=
  <version>)` so packages that depend on xrdp stay installable.
- **ABI coupling.** `fastrdp-proxy-module` is built against
  `/opt/fastrdp/lib/pkgconfig` and depends on exactly that FreeRDP release:
  `fastrdp-freerdp3 (>= X~), fastrdp-freerdp3 (<< X+~)`.
- **Updating.** Bump version/url/sha256 in `third_party/sources.yml`, check the
  series with `third_party/fetch.sh <name> /tmp/x`, and add an entry to
  `packaging/<freerdp|xrdp>/debian/changelog` with the new upstream version
  (`3.32.2-1`, resp. `<xrdp>+xorgxrdp<xorgxrdp>-1` for xrdp). Changing only a
  patch: bump the Debian revision (`-2`). `prepare-vendored.sh` refuses to build
  if the changelog and `sources.yml` disagree.

**Corresponding source.** The vendored binaries link the distributions' GPL FFmpeg
and x264, so they are distributed under GPL-3.0-or-later terms
([licensing.md](licensing.md)). CI archives each vendored build tree before building
it (`packaging/ci/make-source-archive.sh`: patched source, `debian/`, build scripts,
pristine upstream tarballs, patches, `SHA256SUMS`). `publish.sh` publishes the archives
under `sources/<package>_<version>/` next to the repository, for exactly the versions
in the pool, and refuses to publish a vendored package without them. Stable releases
also attach the `.source.tar.xz` files.

**Why separate source packages** for the vendored builds (instead of more binary
packages in `debian/`): they have their own upstream sources, licenses, version
numbers and release cycle, and a FreeRDP build takes far longer than the rest of
fastrdp. As separate source packages they are rebuilt only when their inputs
change (CI caches them), and fastrdp releases do not churn their versions.

## Versions

| Build | `fast-rdp-server` | vendored |
|---|---|---|
| tag `v0.2.0` (stable) | `0.2.0~deb13`, `0.2.0~ubuntu26.04` | `3.35.0-1+build20261224053000~deb13`, ... (changelog version + build time) |
| main (testing) | `0.2.0+git20261019174203.2a530f1~deb13` (changelog version + commit time + sha) | same as stable |

The `~<distro>` suffix makes the two distro builds distinct files in one pool,
and sorts below anything else, so on every distro `stable < testing of the same
base < next release`. Only release tags `v<major>.<minor>[.<patch>]` are
published; pre-release tags are rejected (they would sort above the release).
The `debian/changelog` version always matches git: the release commit adds the
entry and the tag `v<version>` names the same version. It is not bumped ahead
after tagging, so testing builds carry the last release's version plus
`+git<time>.<sha>`, which sorts above that release's stable build.

A tag build fails (`packaging/ci/upstream-version.sh`, before anything is built or
published) unless the tag is the release it names: `v<version>` equals the
`debian/changelog` version of the tagged commit, and that commit is on `main` (CI
fetches `origin/main` for the check). A mistyped tag, or one on a branch, therefore
never reaches the stable channel.

**Vendored packages: `+build<time>`.** Their version is the changelog version of
`packaging/<name>/debian/changelog` plus the UTC time of the build
(`set-version.sh <version> <distribution> <suffix> <build>`):
`3.35.0-1+build20261224053000~deb13`. CI rebuilds a vendored package for an unchanged
changelog version when a build dependency changed in the distribution or the cache
expired (see [CI](#ci)); with the build time that rebuild is a newer version, which apt
offers to the hosts, and a new file in the pool. The order is: builds before this
scheme (`3.35.0-1~deb13`) < first build < rebuild < next changelog revision
(`3.35.0-2+build...~deb13`). The `.deb`s are cached with their version, so `main` and a
tag that hit the same cache publish the identical file to both channels.
`publish.sh` refuses a package of the new build whose name and version the other
channel has already published with other content. The roles compare the installed
vendored version (without the distro suffix) against the changelog revision
(`fastrdp-outdated-packages.sh`): any build of that revision is new enough, so a
rebuild alone is not "older than these roles"; it arrives with `apt upgrade` or
`fastrdp_apt_package_state: latest`.

## Building locally

```sh
# fast-rdp-server needs fastrdp-freerdp3 installed (it provides /opt/fastrdp/lib/pkgconfig)
dir=$(packaging/ci/prepare-vendored.sh freerdp /tmp/vendored)
sudo packaging/ci/install-build-deps.sh "$dir"
(cd "$dir" && dpkg-buildpackage -us -uc -b)
sudo apt install /tmp/vendored/fastrdp-freerdp3_*.deb

sudo packaging/ci/install-build-deps.sh ./
make deb                                   # = dpkg-buildpackage -us -uc -b; .debs in ..
lintian ../fast-rdp-server_*.changes

dir=$(packaging/ci/prepare-vendored.sh xrdp /tmp/vendored)   # likewise for fastrdp-xrdp
```

`debian/rules` runs the broker and webgate unit tests and the PAM module test
(`DEB_BUILD_OPTIONS=nocheck` skips them).

## CI

`.github/workflows/packages.yml`, all builds in `ubuntu:26.04` and
`debian:trixie` containers:

1. **tests** (both distros): `make test-all` with `FASTRDP_TESTS_STRICT=1` (a
   missing tool fails instead of skipping): broker, webgate, PAM, GPU report, shell
   tests of the build/CI/publish scripts, Ansible syntax check and template rendering,
   setup assistant and preflight, ansible-lint, shellcheck; actionlint on resolute.
   Inventory and CI mapping of every test: [tests/README.md](../tests/README.md).
2. **vendored** (per distro x {freerdp, xrdp}): `prepare-vendored.sh` +
   `make-source-archive.sh` (corresponding source, before the build) +
   `dpkg-buildpackage` + lintian; for xrdp also the FFmpeg encoder test
   (`make test-xrdp-encoder`) against the built tree. Cached with `actions/cache`;
   the key is the upstream sha256 value(s) from `sources.yml` plus the hashes of
   `patches/<name>/**`, `packaging/<name>/**`, `third_party/build-<name>.sh`,
   `fetch.sh` and the CI scripts, plus the distribution side:
   `packaging/ci/build-deps-key.sh` lists the version apt would install now of every
   Build-Depends package, the toolchain and lintian (the list is in the job log). A
   cache hit reuses the identical `.deb`s; a distribution update of any build
   dependency (a new Xorg video ABI, a libavcodec or OpenSSL update) rebuilds, as a
   newer version (`+build<time>`, see [Versions](#versions)).
3. **build** (per distro): for a tag, checks that it names the changelog version and
   is on `main` ([Versions](#versions)); installs the vendored `fastrdp-freerdp3`, builds
   `fast-rdp-server`, runs lintian (`--fail-on error`), then installs **all**
   packages in the container and runs `tests/packaging/check-installed.sh` (users
   and groups, units, module RUNPATH, DT_RPATH of the vendored binaries, FreeRDP
   resolved from `/opt/fastrdp`, Python imports, broker `--check`, xrdp FFmpeg build).
4. **e2e** (per distro): installs the vendored FreeRDP and runs the proxy suites
   against it: TLS, Kerberos NLA, smartcard via p11-kit and smartcard with SoftHSM
   loaded directly (regression test of `patches/freerdp`).
5. **krb5-spnego** (per distro, informational): reports whether the distribution's
   MIT krb5 has the SPNEGO mechListMIC bug as a warning.
6. **publish** (push to `main` or tag `v*`, after tests, build and e2e): rebuilds the
   APT repository, force-pushes it as a single commit to `gh-pages` and starts the
   `pages` workflow on `main`, which deploys that tree to GitHub Pages and waits until
   the site serves it (see [Pages](#pages)).
7. **release** (tags, after publish): attaches the `.deb`s and the source archives to a
   GitHub release. Its own job, so the third-party release action runs with
   `contents: write` only, on a runner that never held the signing key.

**Distribution drift.** The workflow also runs every Monday (`schedule`, 05:17 UTC)
on `main`, without publishing: tests, vendored builds, install test and e2e suites
against the archives as they are that day. An Ubuntu or Debian update that breaks a
build, the install or a login then fails that run, and GitHub sends its failure
notice, instead of surfacing on the next push. The vendored packages are rebuilt
whenever their build dependencies changed (cache key above).

**Upstream watch.** `.github/workflows/upstream-watch.yml` runs
`third_party/upstream-watch.py` every Monday (05:43 UTC, and by hand with *Run
workflow*): newer upstream releases, the patch series on them and on upstream's
development heads, and security advisories. Details: [vendoring.md](vendoring.md#upstream-watch).

### Publishing: concurrency and retry

Every publish rebuilds the whole `gh-pages` tree: the channel being published from
the new packages, the other channel carried over from the current `gh-pages` tip.
So two publishes must never interleave (the later push would drop the earlier
one's channel), and no publish may be dropped:

- **One queue.** The publish job is in the concurrency group `apt-repository`
  with `queue: max`: publishes run one at a time, in the order they reach the
  job, up to 100 waiting. Without `queue: max` a group holds only one *pending*
  job and a newer one cancels it: a `main` publish arriving while a tag publish
  waits would cancel the tag's stable publish and its GitHub release
  ([GitHub docs: control workflow concurrency](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency),
  [changelog 2026-05-07](https://github.blog/changelog/2026-05-07-github-actions-concurrency-groups-now-allow-larger-queues)).
  actionlint does not know `queue` yet: `.github/actionlint.yaml` ignores that one
  message.
- **Compare-and-swap push.** `packaging/ci/publish-gh-pages.sh` fetches the
  `gh-pages` tip, runs `publish.sh` against it and pushes with
  `--force-with-lease=refs/heads/gh-pages:<that tip>`. If `gh-pages` moved in the
  meantime (anything outside the queue: a manual push, a re-run of an old
  workflow), the push is rejected and fetch + build + push are repeated, at most
  `PUBLISH_ATTEMPTS` (3) times; after that the job fails without overwriting
  anything. A failed `ls-remote` fails the job too: only a branch that does not
  exist is treated as an empty repository.
- The workflow-level group `packages-<ref>` is per ref: it serializes the runs of
  `main` (a newer pending `main` run replaces an older pending one, which is fine:
  the newer build supersedes it) and has no effect between `main` and tags.

`tests/packaging/test_publish_gh_pages.sh` (`make test-scripts`) runs the script
against a local bare repository with a concurrent publish of the other channel
during the build.

### Publishing: the old tree is verified

Carrying the other channel over signs it again, so `publish.sh` does not trust the
`gh-pages` tree it reads: whoever can push to that branch (any token with
`contents: write`) could have replaced a package there. Clients would reject the
unsigned change, but the next publish would sign it. A suite is carried over only if

- its `InRelease` is signed by the signing key (`gpgv` against the public part of
  `APT_SIGNING_KEY_ID`), and the signed `Release` is for that suite,
- its `Packages` file has the SHA256 the signed `Release` gives,
- every package is a plain path below `pool/` and has the SHA256 from `Packages`.

Otherwise the publish stops before anything is signed or pushed, and names the suite
and the file. A suite the branch does not have at all is empty (first publish). Limits:
a complete earlier tree, put back with its signatures, passes (the check cannot know
which publish was the last one), and `sources/` (not signed, not installed by apt) is
carried over as it is. `tests/packaging/test_publish.sh` covers a replaced package, a
changed `Packages`, a suite signed with another key, a missing signature, another
suite's signed tree and paths outside `pool/`.

## APT repository

### Layout

One repository, one suite per distro release and channel, component `main`,
architecture `amd64`:

| Suite | Contents |
|---|---|
| `resolute-stable` / `trixie-stable` | latest release tag |
| `resolute-testing` / `trixie-testing` | latest build of `main` |

Each suite contains all nine packages built for that distro release (the
vendored FreeRDP/xrdp and the proxy module are linked against that release's
libraries, so Debian and Ubuntu binaries cannot be shared). The pool is shared;
the `~<distro>` version suffix keeps file names apart.

### Why reprepro

reprepro (not aptly): the repository is rebuilt from scratch on every publish
(`packaging/apt/publish.sh`): new packages for the channel being published, the
other channel carried over from the current `gh-pages` tree. So no database
has to be persisted between runs, and reprepro's static `conf/distributions`
(`packaging/apt/distributions`) plus `includedeb`/`export` cover everything
needed. aptly's strengths (mirrors, snapshots, publishing from a persistent
database) would need that database stored somewhere. Signing is done by
`publish.sh` with `gpg` directly (`InRelease` + `Release.gpg`, SHA512), which also
handles a passphrase-protected key.

### Signing key and secrets

Create a dedicated signing key (on a trusted machine):

```sh
export GNUPGHOME=$(mktemp -d)
gpg --batch --passphrase '' --quick-gen-key \
    'fast-rdp-server APT repository <marcel@linux-ng.de>' ed25519 sign 3y
KEYID=$(gpg --with-colons --list-secret-keys | awk -F: '/^fpr:/ {print $10; exit}')
gpg --armor --export-secret-keys "$KEYID" > apt-signing-key.asc   # -> secret
gpg --armor --export "$KEYID" > fast-rdp-server-archive-keyring.asc  # public, keep a copy
```

Repository secrets (Settings > Secrets and variables > Actions):

| Secret | Value |
|---|---|
| `APT_SIGNING_KEY` | contents of `apt-signing-key.asc` (ASCII-armored secret key, exactly one) |
| `APT_SIGNING_KEY_PASSPHRASE` | optional, if the key has a passphrase |

The workflow reads the key's fingerprint after importing it and signs with that key.
The fingerprint is printed in the job log and shown on the repository's index page.

Then delete `apt-signing-key.asc` and `$GNUPGHOME` (or keep them offline).
Publishing is skipped in forks (`repository_owner` check) and fails loudly if the
secret is missing.

Who can read the key in CI: only the step that imports it (`APT_SIGNING_KEY`) and the
step that signs and pushes (passphrase, `GH_TOKEN`) get the secrets, not the whole
job; the next step kills `gpg-agent` and deletes the imported keyring
(`$RUNNER_TEMP/gnupg`), also after a failure, before the job's later steps (among
them the third-party `softprops/action-gh-release`) run. Checkouts keep no token in
`.git/config` (`persist-credentials: false`; the gh-pages push passes it as an HTTP
header from the environment, `GIT_CONFIG_*`, not in the URL or on a command line).
All actions are pinned to commit SHAs with the version as a comment; Dependabot
(`.github/dependabot.yml`) opens weekly update PRs for them. A moved tag of an action
therefore cannot reach the key, which would let it sign packages every fastrdp host
installs as root. The one third-party action (`softprops/action-gh-release`) runs in
the separate `release` job.

### Pages

`.github/workflows/pages.yml` deploys the site (`actions/configure-pages`,
`upload-pages-artifact`, `deploy-pages`). The publish job starts it after its
`gh-pages` push (`gh workflow run pages.yml --ref main`, permission `actions: write`),
for `main` and for release tags alike. Its job is in the same `apt-repository` queue,
so it runs after that publish and deploys the `gh-pages` tip as it is then; every
publish starts one, so the last deployment carries the latest tree. `gh-pages` stays
the record of the published tree: the next publish reads the other channel from it,
and the first push to `main` creates it.

Always from `main`: v0.5.0's publish deployed from the tag run (ref `v0.5.0`); the
deployment reported success, but the site kept serving the previous `main`
deployment (stable suites at 0.4.4, the new `.deb`s 404 also on CDN misses), and
hosts stopped in the base role's package check. So after deploying, the workflow
runs `packaging/ci/check-pages-live.sh`: every `dists/*/InRelease` of the deployed
tree must be byte-identical at the public URL, retried every 30 s for up to 15
minutes (the CDN caches 10); otherwise the run fails and names the stale suites with
both dates. A stale site is then a red CI run, not a failed `make deploy`. To redeploy
by hand: Actions > pages > Run workflow (branch `main`), or
`gh workflow run pages.yml --ref main`.

GitHub must not build Pages from the branch (its "pages build and deployment"
workflow would publish a second time on every push, with an outdated Node.js 20
action). Repository settings:

1. Settings > Pages > Build and deployment > Source: **GitHub Actions**
   (or `gh api -X PUT repos/linuxrrze/fast-rdp-server/pages -f build_type=workflow`).
2. Settings > Environments > `github-pages` > Deployment branches and tags: `main`
   (a tag rule `v*` is no longer needed).

The deployment leaves out dotfiles (`.nojekyll` is only in the branch; Pages runs no
Jekyll for an Actions deployment anyway).

Key rotation: publish the new public key next to the old one first (both in
the clients' `Signed-By` file, i.e. in `packaging/apt/fast-rdp-server-archive-keyring.asc`,
the old key first: a `fastrdp-archive-keyring` update brings it to the hosts), then
switch the secrets, with the new key first in that file. The first publish with the new
key finds a `gh-pages` tree signed with the old one, which the verification above
refuses. For that publish, commit the old public key as
`packaging/apt/previous-signing-keys.asc`: the workflow passes the file to `publish.sh`
as `APT_PREVIOUS_KEYS` (public keys, armored or binary, that may have signed the old
tree as well). Every publish signs all suites, so the file can be removed after the
first successful one. The same variable serves a manual run of `publish.sh`.

### Client setup

The keyring package brings the key and the APT source (`<codename>-stable` of the
running release; it adds none if a source already names the repository). `publish.sh`
puts its newest version at a fixed name and refuses to publish when its key is not the
signing key (the key is `packaging/apt/fast-rdp-server-archive-keyring.asc`; a new
signing key needs a new copy there first):

```sh
curl -fsSLO https://linuxrrze.github.io/fast-rdp-server/fastrdp-archive-keyring.deb
sudo apt install ./fastrdp-archive-keyring.deb
sudo apt update
sudo apt install fastrdp-server                # + fastrdp-webgate for browser access
```

By hand instead:

```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSLo /etc/apt/keyrings/fast-rdp-server.asc \
    https://linuxrrze.github.io/fast-rdp-server/fast-rdp-server-archive-keyring.asc
gpg --show-keys /etc/apt/keyrings/fast-rdp-server.asc   # compare the fingerprint
```

`/etc/apt/sources.list.d/fast-rdp-server.sources` (suite = codename +
channel, e.g. `trixie-stable`, `resolute-testing`):

```
Types: deb
URIs: https://linuxrrze.github.io/fast-rdp-server
Suites: resolute-stable
Components: main
Architectures: amd64
Signed-By: /etc/apt/keyrings/fast-rdp-server.asc
```

```sh
sudo apt update
sudo apt install fastrdp-server
```

`fastrdp-server` installs the components with their default configuration; the
site-specific steps are in [manual-setup.md](manual-setup.md). The single packages
(`fastrdp-broker libpam-fastrdp-token fastrdp-proxy-module fastrdp-session
fastrdp-xrdp`) are what the Ansible roles install.

No backports or pinning are needed on Debian 13: the proxy module uses
`fastrdp-freerdp3`, not the distribution's FreeRDP.

## Ansible: installing from the repository

`fastrdp_install_method` (role `base`, default `build`):

| Value | Behaviour |
|---|---|
| `build` | unchanged: copy from the checkout, compile on the host |
| `apt` | add the repository (`base` role) and install the packages |

```yaml
fastrdp_install_method: apt
fastrdp_apt_channel: stable          # or testing
fastrdp_apt_key_checksum: "sha256:<sha256 of the .asc file>"   # recommended
# fastrdp_apt_repo_url, fastrdp_apt_suite, fastrdp_apt_key_url, fastrdp_apt_package_state,
# fastrdp_apt_key_refresh
```

The repository key: on a host without it the `base` role downloads
`fastrdp_apt_key_url` once (to `/etc/apt/keyrings/fast-rdp-server.asc`, checked against
`fastrdp_apt_key_checksum`), installs `fastrdp-archive-keyring` from the repository and
then points `Signed-By` at that package's key
(`/usr/share/keyrings/fast-rdp-server-archive-keyring.asc`); the downloaded file is
removed. Every run keeps the keyring package at the latest version, so an extended
expiry date or a new signing key reaches the hosts as a package update (a downloaded
file would never be refreshed). A host that missed such an update rejects the
repository and cannot fetch the new keyring package: run the roles once with
`-e fastrdp_apt_key_refresh=true` (downloads the key again and uses it until the
package is up to date; if `apt update` already fails in the base packages task, remove
`/etc/apt/sources.list.d/fast-rdp-server.sources` first).

In `apt` mode the roles install `fastrdp-broker` + `libpam-fastrdp-token`
(broker), `fastrdp-freerdp3` + `fastrdp-proxy-module` (freerdp_proxy),
`fastrdp-xrdp` + `fastrdp-session` (xrdp; desktops and plasma_krdp as needed) and
`fastrdp-webgate` (web_gateway). Configuration templates, certificates, keytabs,
firewall rules and service enablement are the same in both modes. xrdp's
`startwm.sh` and the token-only `/etc/pam.d/xrdp-sesman` are copied from the
installed `fastrdp-session` package. The identity role installs `fastrdp-broker`
early (before the broker role) for the TERMSRV helpers.

Switching an existing host from `build` to `apt` is supported: package files
replace the copied ones, and the roles remove unit copies in `/etc/systemd`,
`/usr/local/sbin/fastrdpctl` and `/usr/local/sbin/fastrdp-termsrv-{check,keytab}`
(the keytab watcher copy is disabled first, then the packaged one is enabled). Source-built binaries under `/usr/local`
(old xrdp builds) are left in place; remove them by hand.

## Lintian

CI runs lintian with `--fail-on error`. Overrides, all with a reason in the file:

- `fastrdp-freerdp3`, `fastrdp-proxy-module`: `dir-or-file-in-opt` (see the
  vendoring policy above).
- `fastrdp-xrdp`: `custom-library-search-path RUNPATH /usr/lib/xrdp`: xrdp's
  private libraries live in `/usr/lib/xrdp`, found through the RUNPATH libtool
  sets; same layout as upstream. And `RUNPATH /usr/lib/xorg/modules` on
  `libxorgxrdp.so`: the glamor build links `libglamoregl.so` from the Xorg module
  directory (upstream's `-R$(XORG_SERVER_MODULES)`).

Remaining informational tags come from the upstream files (`.desktop` entries
without `Icon`, units without `Documentation=`).
