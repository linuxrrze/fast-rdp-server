# Vendored dependencies

fastrdp builds its **own patched copies** of the dependencies it needs fixes in,
instead of using the distribution packages. The patches are kept local for now. They
will be offered upstream once the whole stack works (see [upstream.md](upstream.md)),
and each vendored build can be dropped when its fixes reach the distributions.

## What is vendored

| Dependency | Version | Local patches | Installed to | Used by |
|---|---|---|---|---|
| FreeRDP | 3.35.1 | `patches/freerdp/`: PKCS#11 slot id fix (client-side smartcard logon); Remote Credential Guard: negotiation answer instead of a dropped connection, TSRemoteGuardCreds without `supplementalCreds` (server side); proxy: client context freed again (3.34.2 leak) | `/opt/fastrdp` (private) | `freerdp-proxy` + fastrdp module, `xfreerdp` and rdpbench (H.264), e2e tests |
| xrdp | 0.10.8 | `patches/xrdp/`: FFmpeg H.264 encoder (VA-API, NVENC, QSV) | `/usr` (package), `/usr/local` (Ansible build) | X11 sessions |
| xorgxrdp | 0.10.5 | none (built together with xrdp, with glamor) | Xorg module directory | X11 sessions |

Not vendored:
- **MIT krb5.** `patches/krb5/` holds the upstream SPNEGO mechListMIC fix for
  reference only. Nothing in fastrdp's paths uses an MIT SPNEGO acceptor:
  freerdp-proxy, gnome-remote-desktop and KRdp all use WinPR's. Replacing the
  system's libkrb5 would affect every Kerberos user on the host.
  `tests/krb5-spnego/run.sh` shows whether a host's krb5 is affected (fixed in 1.22.2).
- **gnome-remote-desktop, KRdp, the distribution's freerdp3.** These are unchanged
  and keep linking the distribution's FreeRDP.

## Is each piece really required?

Checked 2026-10-19 against the distribution packages. Each patch directory has a
README with the full reasoning, evidence and the condition for dropping it.

| Item | Required? | Why | Without it | Regression test | Drop when |
|---|---|---|---|---|---|
| Vendored **FreeRDP** | **yes** | The proxy needs ≥ 3.32 (`CertificatePolicy`). Debian 13 ships 3.15.0 (3.32.1 only in backports); Ubuntu 26.04 ships 3.32.1. One tested version everywhere; H.264 in fastrdp's client builds | No supported proxy on Debian 13 without backports; version drift between distributions | e2e suites with `FREERDP_PREFIX=/opt/fastrdp` | Both distributions ship ≥ 3.32 *and* the `patches/freerdp` fixes are in their FreeRDP (the slot id fix only while fastrdp ships the client) |
| `patches/freerdp/0001` slot id | **client side only** | Fixes PKINIT smartcard logon of the `xfreerdp` that fastrdp ships, with PKCS#11 modules using slot ids ≥ 65536 (SoftHSM2, some HSMs). The server never runs this code. OpenSC/YubiKey PIV are unaffected | `fastrdp-freerdp3`'s client fails PKINIT with such tokens; the SoftHSM e2e regression test fails | `SC_MODULE=softhsm tests/proxy-e2e/run_smartcard.sh` | A FreeRDP release contains the fix |
| `patches/freerdp/0002` RCG negotiation | **yes** (server) | A client that requires Remote Credential Guard (`mstsc /remoteGuard`) gets an RDP_NEG_RSP without REDIRECTED_AUTHENTICATION_MODE_SUPPORTED ([MS-RDPBCGR] 2.2.1.2.1) and can report the refusal; FreeRDP dropped the TCP connection instead | Such clients see a bare connection close and a generic network error | `run.sh`, `run_nla.sh` (client with `E2E_REMOTE_GUARD=1`) | A FreeRDP release answers instead of dropping |
| `patches/freerdp/0003` TSRemoteGuardCreds parsing | **only with `AcceptRemoteGuard=true`** (server) | `supplementalCreds` is optional ([MS-CSSP] 2.2.1.2.3); FreeRDP's server rejected credentials without it, and FreeRDP clients never send it | Remote Credential Guard logins from FreeRDP clients fail at NLA | `run_nla.sh` ("RCG accepted" checks) | A FreeRDP release parses them |
| Vendored **xrdp/xorgxrdp** | **yes** | Debian 13 and Ubuntu 26.04 ship xrdp 0.10.1: no H.264 (0.10.2), no unprivileged daemon (0.10.2/0.10.5), none of the `gfx.toml` settings fastrdp renders; 19 later CVE fixes only as far as backported | X11 sessions without H.264, xrdp running as root, configuration partly ignored | `build-xrdp.sh` feature checks; xrdp e2e via the smoke test on a host | Both distributions ship ≥ 0.10.5 *and* the encoder patch is upstream |
| `patches/xrdp/0001` FFmpeg encoder | **yes, for GPU encoding** | The only way to use VA-API/QSV/NVENC in xrdp sessions in a released xrdp; falls back to libx264 | CPU-only H.264 (x264), about one core or more per active 1080p session | `patches/xrdp/test/run_test.sh` (libx264 path, GPU→fallback, fallback disabled) | An xrdp release offers VA-API hardware encoding |
| `patches/krb5/0001` SPNEGO MIC | **no** (reference only, not built) | No fastrdp login path uses an MIT SPNEGO acceptor (proxy, g-r-d and KRdp use WinPR; xrdp gets tokens). Kept as root-cause evidence and for distribution bug reports | nothing changes for fastrdp | `tests/krb5-spnego/run.sh` checks a host | Distributions ship krb5 ≥ 1.22.2 |

## One source of truth

| File | Role |
|---|---|
| `third_party/sources.yml` | version, URL, sha256 and patch series per dependency |
| `patches/<name>/series` + `*.patch` | the local patches, applied in order |
| `third_party/fetch.sh NAME DIR` | download (or `$FASTRDP_SOURCES_CACHE`), verify sha256, unpack, apply series |
| `third_party/build-freerdp.sh SRC [DESTDIR]` | build into `/opt/fastrdp`; `--deps` prints the build dependencies |
| `third_party/build-xrdp.sh XRDP XORGXRDP [DESTDIR]` | build xrdp + xorgxrdp; `--deps` likewise |
| `third_party/build-key.sh freerdp\|xrdp` | hash of all build inputs (Ansible rebuild key) |

Three consumers use exactly these files, so the patch set cannot diverge:
- the Ansible `build` path (roles `freerdp_proxy`, `xrdp`);
- the packages `fastrdp-freerdp3` and `fastrdp-xrdp` ([packaging.md](packaging.md));
- CI, whose cache keys cover the same inputs. The package version is the changelog
  version plus the build time (`3.35.0-1+build<UTC time>~deb13`), so a rebuild of an
  unchanged changelog version is a newer package ([packaging.md](packaging.md#versions)).

`packaging/ci/check-build-deps.sh` (part of `make lint`) checks that the packages'
Build-Depends cover each script's `--deps`.

**Lab-only variants** are not part of any series. `patches/xorgxrdp-lab/` holds
diagnostic patches that only the Ansible `build` path applies, each behind its own LAB
ONLY variable that also goes into the build stamp (so toggling it rebuilds); the
packages never contain them, and the common role refuses the variable with
`fastrdp_install_method: apt`. Today, both for backlog A9 and combinable:
`0001-gfxpro-no-tile-skip.patch` (`fastrdp_xorgxrdp_lab_gfxpro_no_tile_skip`), which
makes xorgxrdp's RemoteFX Progressive capture send every damaged tile, and
`0002-gfxpro-fill-partial-tiles.patch` (`fastrdp_xorgxrdp_lab_gfxpro_fill_tiles`),
which converts a partially damaged tile whole from the frame buffer instead of
zero-filling it. Checked 2026-10-26 (0001) and 2026-10-27 (0002, alone and with 0001 in
either order): they apply to the 0.10.5 tarball and `module/rdpCapture.c` compiles
without warnings (alone, against Ubuntu 26.04's `xserver-xorg-dev` headers); the full lab
build is untested.

## Build details that matter

- **Private prefix with `DT_RPATH`.** Every FreeRDP binary and library in
  `/opt/fastrdp` has `DT_RPATH $ORIGIN/../lib`, not `RUNPATH`. A RUNPATH would lose
  to `LD_LIBRARY_PATH`, so the unpatched distribution `libfreerdp3` could be loaded
  instead. `build-freerdp.sh` fails if the RPATH is missing. The e2e tests and
  rdpbench link their own binaries the same way.
- **H.264.** `WITH_GFX_H264` follows from `WITH_VIDEO_FFMPEG`. The script checks the
  generated `config.h`, because the Ubuntu 26.04 freerdp3 is built without it.
- **Relocatable pkg-config files.** FreeRDP's `.pc` files use
  `prefix=${pcfiledir}/../..`. The proxy module takes `proxy_plugindir` from them
  and normalises the path, so it installs into `/opt/fastrdp/lib/freerdp3/proxy`.
- **xrdp checks without running xrdp.** `build-xrdp.sh` reads
  `xrdp_configure_options.h` to confirm `--enable-x264` / `--enable-ffmpeg`. The
  binary's RUNPATH is `/usr/lib/xrdp`, so it cannot run from a DESTDIR on a builder.
- **glamor needs `xserver-xorg-core` to build:** `libglamoregl.so` comes from the
  Xorg module directory.

## Updating a dependency

1. Bump `version`, `url` and `sha256` in `third_party/sources.yml`. Use upstream's
   published checksum and compare it with `sha256sum` (the [upstream watch](#upstream-watch)
   prints the new `url` and the `sha256` of what it downloaded).
2. `third_party/fetch.sh <name> /tmp/x` shows whether every patch still applies.
   Refresh a patch that applies only with an offset, or fix it if it fails.
3. Add a changelog entry in `packaging/<freerdp|xrdp>/debian/changelog`. A change to the patches
   alone bumps the Debian revision (`3.32.2-1` → `3.32.2-2`, [packaging.md](packaging.md)).
4. Test against the new build:
   ```sh
   third_party/build-freerdp.sh /tmp/x/freerdp-<v> /tmp/stage
   FREERDP_PREFIX=/tmp/stage/opt/fastrdp make test-e2e test-e2e-nla test-e2e-smartcard
   SC_MODULE=softhsm FREERDP_PREFIX=/tmp/stage/opt/fastrdp tests/proxy-e2e/run_smartcard.sh
   ```
   The last command exercises the slot id fix (SoftHSM without p11-kit).
5. Once a patch is in an upstream release, delete it from the series. When a series
   is empty and the distributions ship that release, drop the vendored package.

## Upstream watch

`third_party/upstream-watch.py` (`make upstream-watch`; weekly in CI,
`.github/workflows/upstream-watch.yml`) checks each source in `sources.yml`:

| Check | Source of truth | Result |
|---|---|---|
| **Release** | release tags of `repo` with the prefix of the pinned tag (`v` for xrdp), digits and dots only (no `-rc`) | a newer one is *attention*: its `url` and `sha256` for step 1 above, then the series on its tarball |
| **Development heads** | the branches in `watch` (FreeRDP `master`; xrdp `v0.10`, the next 0.10.x, and `devel`, the next major) | the series on each head: *warning* only, early notice of what the next release breaks |
| **Advisories** | GitHub security advisories of `repo` | one whose affected range includes the pinned `version` is *attention*. When the range cannot be read (it is free text: `<- 3.33.1` has been seen), a newer fix in the same major line from `patched_versions` counts as affected; otherwise it is listed for a manual check if it was published in the last 14 days (`--days`) |

The series is applied in order, as `fetch.sh` does. Each patch is **clean**,
**offset** (applies with an offset or fuzz: refresh it, step 2), **upstream** (applies
in reverse: fixed upstream, drop it, step 5) or **FAILS** (the later patches are still
tried).

Exit status 1 means attention: the CI run fails, so GitHub sends a notice. Findings are
annotations and the job summary of the run, which can be read without signing in.
Exit 2: a network error, or advisories that could not be read (the GitHub API allows
60 requests an hour without `GITHUB_TOKEN`; the rest is still reported).

## Tested (2026-10-19, Ubuntu 26.04 sandbox, no root; extracted build deps)

- `fetch.sh`: all three sources verify and patch cleanly; a bad name is rejected.
- `build-freerdp.sh` (3.32.2 + slot fix):
  - builds, with DT_RPATH and H.264;
  - `ldd` resolves the private libraries even with the distribution's FreeRDP 3.32.1
    on `LD_LIBRARY_PATH`;
  - `fastrdp-freerdp3_3.32.2-1` builds through `dpkg-buildpackage`; lintian is clean
    apart from the changelog distribution, which CI sets.
- `build-xrdp.sh`: builds with x264, FFmpeg, fuse, glamor and so on. The
  `fastrdp-xrdp` package builds; lintian shows only upstream man-page sections.
- All e2e suites against the vendored FreeRDP pass:
  - TLS 8/8;
  - Kerberos NLA 3/3;
  - smartcard via p11-kit 4/4;
  - smartcard via SoftHSM directly 4/4 (fails with the distribution's FreeRDP).
- The proxy module builds against `/opt/fastrdp` and resolves the plugin
  directory to `/opt/fastrdp/lib/freerdp3/proxy`.

2026-10-21, `3.32.2-2` (patches 0002 + 0003, Remote Credential Guard): scratch build with
MIT Kerberos (server, proxy, client libraries; no X11/FFmpeg), all four e2e suites:
TLS 30/30, Kerberos NLA 11/11, smartcard via p11-kit 4/4 and via SoftHSM 4/4. Against
the same build without 0002/0003: TLS 29/30, NLA 6/11 (the Remote Credential Guard
checks fail).

2026-10-21, `3.32.2-3` (patch 0004, Kerberos user-to-user for mstsc with AD): scratch
build with MIT Kerberos as above, all four e2e suites: TLS 30/30, Kerberos NLA 22/22 (MIT
krb5 1.22.1 KDC in AD mode), smartcard via p11-kit 4/4 and via SoftHSM 4/4. Against the
3.32.2-2 build (0001-0003): NLA 19/22, the user-to-user login fails as in the field report.

2026-10-22, `3.32.2-4` (patch 0005, KDC evidence from the accepted ticket, K11): sysroot
build of the full `build-freerdp.sh` configuration (X11, FFmpeg/H.264, MIT krb5 1.22.1),
all four e2e suites: TLS 39/39, Kerberos NLA 24/24 (AD mode), smartcard via p11-kit 6/6
and via SoftHSM 6/6 (the broker gets `ind:pkinit` from a KDC with `pkinit_indicator`). Against the same build
without 0005: smartcard 5/6, NLA 23/24, TLS 39/39 (no evidence; the module builds without
the new attributes). With a deliberately wrong verification key (user-to-user and
keytab) the indicator is dropped and the proxy logs the failed svc-verifier / PAC
signature, so the e2e checks fail.

2026-10-22, `3.32.2-5` (patch 0006, the proxy forwards Server Status Info PDUs only to
clients that announced them): sysroot build of the full `build-freerdp.sh` configuration,
TLS e2e suite 39/39. No suite exercises the drop itself (no test back-end sends the PDU);
NLA and smartcard suites not rerun (no KDC on the build host; 0006 touches only
`server/proxy/pf_update.c`).

2026-10-22, `3.32.2-6` (patch 0007, PDUs read during PostConnect are input, for the
desktop picker): sysroot build of the full `build-freerdp.sh` configuration, all four e2e
suites: TLS 70/70 (13 new desktop picker checks; 68/68 without zxing-cpp), Kerberos NLA 24/24, smartcard via
p11-kit 6/6 and via SoftHSM 6/6. Without 0007 the module does not offer the picker (it is
compiled out without `FREERDP_PEER_IN_POST_CONNECT`, and a weak reference finds no
`freerdp_peer_in_post_connect()` in an unpatched `libfreerdp3`), so only the picker
checks fail.

2026-10-23, `3.32.2-7` (patch 0008, Shutdown Request Denied for a running session, mstsc's
X): minimal local build of 3.32.2 with 0001–0008 (proxy, server and client libraries; no
Kerberos, X11 or FFmpeg; OpenSSL 3.5.5 from source), TLS e2e suite 78/78 without
zxing-cpp (4 new shutdown checks, 1 new check for a session the back-end ends). Without
0008 (same build, `peer.c` reverted, before the back-end check was added) 75/77: the two
checks for the request during a session fail, the proxy disconnects as before.
`fetch.sh` applies the full series (0001–0009) to the release tarball, and `peer.c`
matches the tested tree; the same revision also carries 0009 (journald appender, CMake
only), which this local build did not include. NLA and smartcard suites not rerun (no Kerberos in that build; 0008 touches only
`libfreerdp/core/peer.c`); the full `build-freerdp.sh` configuration is left to CI.

2026-10-26, `3.32.2-8` (0007 extended: the rerun after a reactivation's Font List inside
`PostConnect` reads nothing): the local build of 2026-10-23 rebuilt with the new
`peer.c` (the series 0001–0009 applies to the release tarball with `--fuzz=0`, and
`peer.c` matches the tested tree), TLS e2e suite 110/110 without zxing-cpp (1 new
check: no read error after the reactivation in proxy I's log). Against the 3.32.2-7
build: 109/110, the new check fails. NLA and smartcard suites not rerun (0007 touches
only `libfreerdp/core/peer.c` and the reactivation is TLS-only in the suite).

2026-11-02, `3.33.0-1` (new upstream release, 13 security advisories): the release
tarball's sha256 matches upstream's published checksum; `fetch.sh` applies the series
0001–0009 with `--fuzz=0` (0008 refreshed for a new `WINPR_ATTR_NODISCARD` line in
`peer.c`, the others only moved). Upstream drops fast-path input before activation
(#13889), so the module's `SelfRedirect` (backlog A5) is removed; the e2e client's input
burst before the Font List now checks that such a client logs in normally. The
Disconnect Provider Ultimatum now carries its reason (#13873): the e2e check of a
session the back-end ended expects "provider initiated" (1). Build and all four e2e suites:
CI only (no local build).

2026-11-10, `3.33.1-1` (new upstream release, 11 security advisories): the release
tarball's sha256 matches upstream's published checksum; `fetch.sh` applies the series
0001–0008 unchanged (0004 and 0005 only moved, no fuzz). 0009 is dropped: upstream
ba36e42a1d passes `WINPR_HAVE_JOURNALD_H` as a private compile definition of libwinpr,
so `config.h` no longer has the macro and `build-freerdp.sh` checks `libwinpr3` for the
appender instead. Build and all four e2e suites: CI only (no local build).

2026-11-10, `3.33.1-2` (`patches/freerdp/0010`, journald appender flushes after each
message, backlog A4): `fetch.sh` applies 0001–0008 and 0010 to the 3.33.1 tarball with
`--fuzz=0`; `journald_log.c` compiles against the 3.33.1 headers. The new
`tests/proxy-e2e/run_journald.sh` was run here only with a stand-in for the appender
(no WinPR build; no root or user namespaces for the real socket path): it fails without
a flush and passes with one. Build, `run_journald.sh` against the real build and the
other e2e suites: CI only.

2026-11-30, `3.34.0-1` (new upstream release; its advisories are not published yet): the
tarball's sha256 matches upstream's published checksum; `fetch.sh` applies the whole
series with `--fuzz=0` after 0005 was refreshed (its `sspi.h` hunk needed fuzz 2 next to
the new `SECPKG_ATTR_WINPR_TSPKG_CONTEXT` 1201; same changed lines). The proxy now aborts
a client that has not finished connecting within `[Server] HandshakeTimeout` (default
30 s), and the module's broker wait happens before that point: `proxy.ini` sets it to
`[FastRDP] Timeout` + 120 s, the module logs an error when it is shorter, and `run.sh`
checks both sides of it (proxies L and M). Build and all e2e suites: CI only (no local
build).

2026-12-01, `3.34.1-1` (bug-fix release): the tarball's sha256 matches upstream's
published checksum; `fetch.sh` applies the whole series unchanged with `--fuzz=0`, and
none of the patched code changed upstream. Against a clean 3.34.0 the changes on
fastrdp's path are a leak fix in the server-side virtual channel queue, the client
disconnecting its channels (drdynvc first) before the MCS state is freed (back-end hop),
NLA sending empty password credentials instead of a smartcard PIN under restricted
admin or disabled delegation, and GFX client capability fixes; `server/proxy` is
unchanged. No module or test change. Build and all e2e suites: CI only (no local build).

2026-12-04, xrdp `0.10.7+xorgxrdp0.10.5-1` (security release, 43 CVEs and 4 further
advisories): the tarball's sha256 checked; `patches/xrdp/0001` applies with `--fuzz=0` and
was refreshed for the new `configure.ac` offsets (otherwise identical), and upstream did
not change `xrdp_encoder.c`, `xrdp_tconfig.[ch]` or `xrdp/Makefile.am`. Configure options
fastrdp passes are all still present (only `--enable-ulalaca` and `--enable-rdpsndaudin`
were removed). Breaking change upstream: `runtime_user`/`runtime_group` are now
mandatory when started as root; fastrdp has set both to `xrdp` since 0.10.6.1. In fork
mode the listener now stays root and each connection drops privileges (0.10.6.1 dropped
the whole daemon after binding); the listener is uid 0 either way, so the broker's
`listener_user = "root"` holds. xup now rejects a screen shared-memory segment not owned
by the X server's uid; fastrdp starts the real Xorg binary as the user (no setuid
wrapper), so the owners match. Build: CI only (no local build). Not yet checked: an
X11 login end to end on a lab host.

2026-12-25, xrdp `0.10.8+xorgxrdp0.10.5-1` (security release, 12 advisories; the 0.10.7
fixes for CVE-2026-81171 and GHSA-q78h-v6gv-p36p were incomplete): the tarball's sha256
checked against the upstream watch's download (upstream publishes no checksum file).
`patches/xrdp/0001` was refreshed: three `xrdp_encoder.c` hunks moved by 2–3 lines, the
patched code is identical. Upstream's fixes in the sibling encoders (x264: buffer sized
for the dimensions rounded up to 16; OpenH264: odd-width UV row) do not apply to the
FFmpeg encoder, which allocates its frame with the rounded size and copies UV rows
whole. The new crop-rectangle and NV12 size checks are in `gfx_wiretosurface1()`, before
the encoder call, so they cover it too. Default `xrdp.ini`, `sesman.ini` and `gfx.toml`
are unchanged; upstream's `startwm.sh` now refuses to start without an X11 session in
`/usr/share/xsessions`, which does not matter because fastrdp installs its own. Local
build (Ubuntu 26.04 sandbox, extracted build deps): `build-xrdp.sh` with xorgxrdp 0.10.5,
`-Werror`, `--enable-ffmpeg`; `patches/xrdp/test/run_test.sh` passes for libx264, the
fallback from `h264_vaapi` and the no-fallback case. Not checked: a GPU encoder, an X11
login end to end on a lab host, the package build.

2026-12-07, `3.34.2-1` (bug and regression fix release, about 100 changes): the tarball's
sha256 matches upstream's published checksum; `fetch.sh` applies the series with
`--fuzz=0` (offsets only). On fastrdp's path: stricter parsing (rdpdr completions, rail
orders, zgfx, licensing, planar clipping, UTF-16 reads, stream bounds), drdynvc fragment
tracking fixes in the proxy, sensitive buffers zeroed before they are freed, blocking
writes fail after `TcpAckTimeout` (default 9 s) without progress, and `peer.c` no longer
ignores failing PDU handlers during the finalization. freerdp-proxy changed who frees
the client context and leaks it on every connection; new `0011` frees it in
`proxy_data_free()` again ([patches/freerdp/README.md](../patches/freerdp/README.md)).
The module needs no change: it reads `pdata->pc` only on the peer thread
(`fastrdp_server_activate()`, NULL-checked) and in the X.509 hook (its own pointer).
`ainput` is now filtered by `[Input] Mouse` and the camera by its enumerator channel;
fastrdp's `proxy.ini` sets both to `true`, so drdynvc stays in passthrough. Build and
all e2e suites: CI only (no local build).

2026-12-18, `3.35.0-1` (feature and bug-fix release): the tarball's sha256 matches
upstream's published checksum. 0005's `sspi.h` hunk needed fuzz (upstream added
`SECPKG_ATTR_WINPR_NTLM_RGUARD_KEY` 1203 next to it) and was refreshed, as were the
patches that applied with offsets; `fetch.sh` now applies the series with `--fuzz=0` and
no offsets. None of the patched code is fixed upstream; the 3.34.2 client context leak
(`0011`) is unchanged. Upstream #14513 makes `proxy_data_get_client_context()` return
with proxyData locked (released by the new `proxy_data_return_client_context()`); only
`0011`'s test calls it and now gives the lock back, the module reads `pdata->pc`
directly ([patches/freerdp/README.md](../patches/freerdp/README.md)). Other changes on
fastrdp's path: drdynvc create requests for a channel id still in use are dropped,
rdpdr handles an empty computer name, `proxy.ini` lists are parsed strictly (white
space or quotes are an error; fastrdp's are empty or `fastrdp`), `[Target] TlsSecLevel`
now applies to every target but only raises the level (fastrdp sets 1 against the
default 2, so the back-end hop stays at 2, as before when it applied only to
`FixedTarget`). `peer.c` refuses unencrypted PDUs under RDP security and now takes the
NLA identity for HYBRID_EX; fastrdp's proxy enables neither. The Soft-Sync timeout is
in the multitransport (UDP) server, which fastrdp does not offer.
Tested here (Ubuntu 26.04 sandbox, no root; build deps extracted from .debs): the
patched build with `BUILD_TESTING=ON`, no compiler warnings in patched files but
upstream deprecations; FreeRDP's ctest 204/204 (incl. `TestFreeRDPProxyContext`);
`run.sh` 130/130, `run_nla.sh` 24/24, `run_smartcard.sh` 6/6 with p11-kit and with
SoftHSM directly. Not run here: `run_journald.sh` (needs root or user namespaces).

Not tested here: installing the packages and running them on a real host, and the
Ansible build path on a real host. CI covers clean-container builds.

2026-12-29, `3.35.1-1` (bug-fix release): the tarball's sha256 matches upstream's
published checksum. 0004, 0005 and 0007 applied with offsets (15 and 6 lines) and were
refreshed, line numbers only; `fetch.sh` now applies the series without offsets. None of
the patched code is fixed upstream; the client context leak (`0011`) is unchanged.
Upstream lists GHSA-j42h-58pj-5pfj as fixed; it was not public on this date, so whether
fastrdp is affected is open. Changes on fastrdp's path: input functions hold a lock until
their PDU is written and the disconnect waits for it, the client side sends every queued
channel message per wake, drdynvc limits the number of open channels, the Kerberos realm
lookup skips `domain_realm` for the default realm, WLog levels and filters reach loggers
made earlier, a termination signal before a cleanup handler is registered is kept. A
server keeps its own OS type in its settings; the client's is in the remote settings
(the module reads neither).
Tested here (Ubuntu 26.04 sandbox, no root; build deps extracted from .debs): the patched
build with `BUILD_TESTING=ON`; FreeRDP's ctest 207/207; `run.sh` 130/130, `run_nla.sh`
24/24, `run_smartcard.sh` 6/6 with p11-kit and with SoftHSM directly. Not run here:
`run_journald.sh` (needs root or user namespaces), the package build, a real host.
