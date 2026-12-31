# Packaging and APT repository

fastrdp is packaged for **Ubuntu 26.04 (resolute)** and **Debian 13 (trixie)**.
GitHub Actions (`.github/workflows/packages.yml`) builds the packages and attaches those
of a release to its GitHub release; the signed APT repository
[deb-repos](https://github.com/linuxrrze/deb-repos) indexes them from there.

## Packages

| Source package | Binary package | Contents |
|---|---|---|
| `fast-rdp-server` (`debian/`) | `fastrdp-broker` | `/usr/lib/fastrdp/python/fastrdp_broker`, `/usr/sbin/fastrdp-brokerd`, `/usr/sbin/fastrdpctl`, `fastrdp-brokerd.service`, `/etc/pam.d/fastrdp`, `/etc/pam.d/fastrdp-tgt`, `/etc/fastrdp/`, example `broker.toml`, default `/etc/fastrdp/broker.toml` (fastrdp-defaults, below); group `_fastrdp-broker`; `/usr/sbin/fastrdp-defaults`, `/usr/sbin/fastrdp-check-host` (`tests/smoke/check-host.sh`); TERMSRV keytab helpers `/usr/sbin/fastrdp-termsrv-check` and `/usr/sbin/fastrdp-termsrv-keytab` (`broker/sbin/`), their settings `/etc/fastrdp/termsrv.conf` (conffile, all commented out), `fastrdp-termsrv-keytab.path` + `.service` (AD machine-password rotation) |
| | `fastrdp-proxy-module` | `/opt/fastrdp/lib/freerdp3/proxy/libproxy-fastrdp-plugin.so`, `fastrdp-proxy.service` (runs `/opt/fastrdp/bin/freerdp-proxy`; a missing front certificate is created first, `/usr/sbin/fastrdp-front-cert`); user `_fastrdp-proxy`; default `/etc/fastrdp/proxy.ini` |
| | `libpam-fastrdp-token` | `/usr/lib/<triplet>/security/pam_fastrdp_token.so` |
| | `fastrdp-session` | `/usr/libexec/fastrdp/*` (startwm.sh, session-plasma, kwin-wayland-launch, wlroots-in-x, clipboard-bridge), `fastrdp-plasma@.service`, `/etc/pam.d/fastrdp-session`, KWin user drop-in in `/usr/lib/systemd/user/plasma-kwin_wayland.service.d/fastrdp.conf`, `/usr/share/xsessions/fastrdp-{sway,labwc,wayfire}.desktop`, the token-only xrdp PAM stack in `/usr/share/fastrdp-session/pam.d/xrdp-sesman`; with `fastrdp-xrdp` (dpkg trigger) fastrdp's xrdp site configuration in place of upstream's |
| | `fastrdp-server` | the whole host: depends on every package of a server and the base packages, recommends the directory packages; `fastrdp-firewall.service` (enabled; loads `/etc/nftables.d/fastrdp.nft`); `/usr/lib/sysctl.d/{60-fastrdp,61-fastrdp-tcp}.conf`, `/usr/lib/modules-load.d/fastrdp-bbr.conf`, resource-limit drop-ins in `/usr/lib/systemd/system/*.d/50-fastrdp.conf`, `/usr/share/polkit-1/rules.d/40-fastrdp-power.rules`; defaults `/etc/nftables.d/fastrdp.nft`, `/etc/krb5.conf.d/fastrdp`, `/etc/sssd/conf.d/50-fastrdp.conf` (with sssd, dpkg trigger) |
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
pristine upstream tarballs, patches, `SHA256SUMS`). A release attaches the
`.source.tar.xz` files next to the `.deb`s, and stops if a vendored package has none
(`packaging/ci/check-release-files.sh`).

**Why separate source packages** for the vendored builds (instead of more binary
packages in `debian/`): they have their own upstream sources, licenses, version
numbers and release cycle, and a FreeRDP build takes far longer than the rest of
fastrdp. As separate source packages they are rebuilt only when their inputs
change (CI caches them), and fastrdp releases do not churn their versions.

## Versions

| Build | `fast-rdp-server` | vendored |
|---|---|---|
| tag `v0.2.0` (release) | `0.2.0~deb13`, `0.2.0~ubuntu26.04` | `3.35.0-1+build20261224053000~deb13`, ... (changelog version + build time) |
| main (CI artifacts only) | `0.2.0+git20261019174203.2a530f1~deb13` (changelog version + commit time + sha) | same as the release |

The `~<distro>` suffix makes the two distro builds distinct files in one pool,
and sorts below anything else, so on every distro `release < main build of the same
base < next release`. Only release tags `v<major>.<minor>[.<patch>]` are
released; pre-release tags are rejected (they would sort above the release).
The `debian/changelog` version always matches git: the release commit adds the
entry and the tag `v<version>` names the same version. It is not bumped ahead
after tagging, so builds of main carry the last release's version plus
`+git<time>.<sha>`, which sorts above that release's stable build.

A tag build fails (`packaging/ci/upstream-version.sh`, before anything is built or
released) unless the tag is the release it names: `v<version>` equals the
`debian/changelog` version of the tagged commit, and that commit is on `main` (CI
fetches `origin/main` for the check). A mistyped tag, or one on a branch, therefore
never becomes a release.

**Vendored packages: `+build<time>`.** Their version is the changelog version of
`packaging/<name>/debian/changelog` plus the UTC time of the build
(`set-version.sh <version> <distribution> <suffix> <build>`):
`3.35.0-1+build20261224053000~deb13`. CI rebuilds a vendored package for an unchanged
changelog version when a build dependency changed in the distribution or the cache
expired (see [CI](#ci)); with the build time that rebuild is a newer version, which apt
offers to the hosts with the next release. The order is: builds before this scheme
(`3.35.0-1~deb13`) < first build < rebuild < next changelog revision
(`3.35.0-2+build...~deb13`). The `.deb`s are cached with their version, so a tag that hits
the cache of `main` releases the identical file. The roles compare the installed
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
   tests of the build/CI scripts, Ansible syntax check and template rendering,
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
6. **release** (tags `v*`, after tests, build and e2e): checks that every package and the
   source of the vendored ones is there (`packaging/ci/check-release-files.sh`) and
   attaches them to the GitHub release. The only job with a token that can write
   (`contents: write`). A push to `main` publishes nothing: its packages are the run's
   artifacts (`debs-<codename>`, `vendored-<codename>-*`).

All actions are pinned to commit SHAs with the version as a comment; Dependabot
(`.github/dependabot.yml`) opens weekly update PRs for them. Checkouts keep no token in
`.git/config` (`persist-credentials: false`).

**Distribution drift.** The workflow also runs every Monday (`schedule`, 05:17 UTC)
on `main`: tests, vendored builds, install test and e2e suites
against the archives as they are that day. An Ubuntu or Debian update that breaks a
build, the install or a login then fails that run, and GitHub sends its failure
notice, instead of surfacing on the next push. The vendored packages are rebuilt
whenever their build dependencies changed (cache key above).

**Upstream watch.** `.github/workflows/upstream-watch.yml` runs
`third_party/upstream-watch.py` every Monday (05:43 UTC, and by hand with *Run
workflow*): newer upstream releases, the patch series on them and on upstream's
development heads, and security advisories. Details: [vendoring.md](vendoring.md#upstream-watch).

## APT repository

The packages are in [linuxrrze/deb-repos](https://github.com/linuxrrze/deb-repos)
(`fast-rdp-server`), on GitHub Pages at
<https://linuxrrze.github.io/deb-repos/fast-rdp-server/>. This repository neither builds
nor signs an APT repository and has no signing key:

- deb-repos' workflow downloads each new `.deb` once, checks it against the SHA-256
  GitHub gives for the release file, and adds it to a signed index. The release job starts
  it with the secret `DEB_REPOS_TOKEN`, a fine-grained token for `linuxrrze/deb-repos` with
  only the permission *Actions: read and write*. Without it, or once it has expired, the
  job only warns: deb-repos also looks for new releases itself every 3 hours, and its
  workflow *Update repositories* can be run by hand.
- One suite per distribution release, component `main`, architecture `amd64`: `trixie`
  (the `.deb13` files) and `resolute` (`.ubuntu26.04`). The binaries are linked against
  that release's libraries and cannot be shared. The last 5 versions of each package are
  kept.
- The `.deb`s stay in the GitHub release: apt's mirror method (`mirror+https`) reads the
  indexes from GitHub Pages and the packages from `github.com`. A host needs HTTPS to
  both, and to the host `github.com` redirects downloads to. Deleting a release, or
  replacing its files, breaks that version for apt.
- Releases only. Builds of `main` are the artifacts of the CI run (GitHub login needed):
  download `debs-<codename>` and the two `vendored-<codename>-*`, then
  `apt install ./*.deb`.

### Client setup

```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSLo /etc/apt/keyrings/deb-repos.asc https://linuxrrze.github.io/deb-repos/deb-repos.asc
gpg --show-keys /etc/apt/keyrings/deb-repos.asc
# 0D5C 3467 BA67 E221 D6E5  979F 6FD2 1624 8732 A014
```

`/etc/apt/sources.list.d/fast-rdp-server.sources` (Ubuntu 26.04: `Suites: resolute`):

```
Types: deb
URIs: mirror+https://linuxrrze.github.io/deb-repos/fast-rdp-server/mirrors.txt
Suites: trixie
Components: main
Architectures: amd64
Signed-By: /etc/apt/keyrings/deb-repos.asc
```

```sh
sudo apt update
sudo apt install fastrdp-server                # + fastrdp-webgate for browser access
```

`fastrdp-server` installs the components with their default configuration; the
site-specific steps are in [manual-setup.md](manual-setup.md). The single packages
(`fastrdp-broker libpam-fastrdp-token fastrdp-proxy-module fastrdp-session
fastrdp-xrdp`) are what the Ansible roles install.

### Moving from the former repository

Up to 0.7.16 the project had its own repository
(`linuxrrze.github.io/` + `fast-rdp-server`, suites `<codename>-stable` and `-testing`,
package `fastrdp-archive-keyring`). It gets no new versions, security updates included,
and apt does not say so. On every host that uses it:

```sh
sudo apt purge fastrdp-archive-keyring         # also removes the source it added
sudo rm -f /etc/apt/sources.list.d/fast-rdp-server.sources /etc/apt/keyrings/fast-rdp-server.asc
```

then the client setup above. The packages keep their names, so installed ones are
upgraded from the new repository; a `-testing` build is older than the next release. The
Ansible roles do all of this (`fastrdp_install_method: apt`): remove
`fastrdp_apt_channel` from the inventory, and `fastrdp_apt_key_checksum` or set it to
the new key file's.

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
fastrdp_apt_key_checksum: "sha256:<sha256 of the .asc file>"   # recommended
# fastrdp_apt_repo_url, fastrdp_apt_uri, fastrdp_apt_suite, fastrdp_apt_key_url,
# fastrdp_apt_package_state, fastrdp_apt_key_refresh
```

The roles refuse packages older than themselves (`debian/changelog` and
`packaging/*/debian/changelog` of the checkout). So use `apt` with a checkout of a release
tag, at the earliest about 3 hours after the release; a checkout of `main` may need
vendored packages that are not released yet: `build`.

The repository key is downloaded once (`fastrdp_apt_key_url`, checked against
`fastrdp_apt_key_checksum`) to `/etc/apt/keyrings/deb-repos.asc`. When the key changes (it
expires on 2031-10-27), apt rejects the repository: run the roles once with
`-e fastrdp_apt_key_refresh=true`, or set the new checksum. If `apt update` already fails
in the base packages task, remove `/etc/apt/sources.list.d/fast-rdp-server.sources` first.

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
