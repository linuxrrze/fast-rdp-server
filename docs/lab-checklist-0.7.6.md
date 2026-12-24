# Lab checklist: v0.7.6

One lab round that closes the open host and client checks of the
[backlog](backlog.md). Every item gives the setup, the steps or script, and what to
bring back. The detailed test plans stay in the linked docs; this page only orders them.
Tick an item when its results are attached; update the backlog row afterwards.

## 0. Before the round

- [ ] Host on **fast-rdp-server 0.7.16** (0.7.15 ships FreeRDP 3.34.0 and xrdp 0.10.6.1, 0.7.14 ships FreeRDP 3.33.0 with patch 0009, 0.7.13 differs only in tests and docs, 0.7.12 ships FreeRDP 3.32.2, 0.7.11 has `SelfRedirect` on by default,
      0.7.10 lacks the three A5 mitigations of item H, 0.7.9 also the fill-tiles lab xorgxrdp variant, 0.7.8 also the lab keypress accounts and the first lab xorgxrdp variant,
      0.7.7 the reactivation switch of A5, 0.7.6 also the TLS key log),
      `fastrdp-freerdp3 3.35.0-1`, `fastrdp-xrdp 0.10.7+xorgxrdp0.10.5-1` (`dpkg -l 'fast*'`), deployed with
      `make deploy INVENTORY=…`.
- [ ] Inventory for the round: `fastrdp_desktop_picker: true`,
      `fastrdp_mfa_mode: code_or_web` with the Keycloak setup of
      [lab-waiting-screen-input.md §2](lab-waiting-screen-input.md#2-setup),
      `fastrdp_proxy_input_trace: true`, `fastrdp_proxy_waiting_screen_observe: false`,
      `fastrdp_proxy_waiting_screen_reactivate: false` (run 2 of A5 turns it on);
      `fastrdp_proxy_waiting_screen_gfx` and `fastrdp_proxy_logon_notify` at their
      default `true` for items H and I, both `false` for items A, C and F (they look for
      the cause without the mitigations). Remove `fastrdp_proxy_self_redirect` from the
      inventory: gone since 0.7.13, the role ignores it.
- [ ] Desktops installed: xfce (xrdp), one wlroots desktop, gnome, plasma.
- [ ] Clients: mstsc on Windows 10 and Windows 11, the Windows App (macOS, iOS),
      xfreerdp3, Remmina.
- [ ] Automated Windows client (optional): set up as in
      [lab-windows-mcp.md](lab-windows-mcp.md).
- [ ] Logs: `journalctl -o short-precise -u fastrdp-proxy -u fastrdp-brokerd
      -u xrdp -u xrdp-sesman` per test, `/var/log/xrdp.log`; on Windows the event log
      *Microsoft-Windows-TerminalServices-ClientActiveXCore/Operational*.
- [ ] `sudo fastrdp-check-host TESTUSER` (since 0.7.12 in `fastrdp-broker`; on a host
      deployed with `fastrdp_install_method: build`, `sudo tests/smoke/check-host.sh
      TESTUSER` from the checkout): all `ok` (includes the A7 template check and the
      Kerberos settings of K2).

## 1. A5: mstsc reconnect in the same process (priority)

Test plan: [lab-waiting-screen-input.md](lab-waiting-screen-input.md) F19, F19b, F19c.
Findings so far: [a5-capture-2026-10-26.md](a5-capture-2026-10-26.md).

Done on 2026-10-26 (0.7.7/0.7.8, mstsc build 26100, Windows 11):

- [x] **Run 1** (switches off): connection 2 black after a session, every time; the
      next connection after a black one worked, but the event log shows it in a new mstsc
      process ([a5-capture](a5-capture-2026-10-26.md#process-ids-in-the-event-log)): to
      check again in the same window.
- [x] **Run 2** (`fastrdp_proxy_waiting_screen_reactivate: true`): the reactivation
      completes, connection 2 still black. The switch stays off.
- [x] **GFX off, first try** (`[Channels] GFX=false`, xfce): connection 2 still black.
      Not conclusive yet: the xfce desktop of connection 1 was black itself (backlog A10)
      and nothing shows whether mstsc started GFX in connection 1.

Next session (in this order; I, J and H first, then A and B):

- [ ] **Before every run:** restart mstsc; `fastrdp_proxy_tls_keylog: true`; on the proxy
      host `sudo tests/lab/a5-collect.sh start <run>` before connection 1 (tcpdump and the
      `ss` loop) and `sudo tests/lab/a5-collect.sh stop <run>` after the last connection
      (key log, journals, xrdp.log, a summary; everything in `/root/fastrdp-lab/<run>`;
      [lab-waiting-screen-input.md §3](lab-waiting-screen-input.md#3-capturing-input-without-leaking-codes),
      *Packet capture*). On the Windows client afterwards
      `tests/lab/windows/rdp-eventlog.ps1 -Clear` (exports mstsc's event log
      *TerminalServices-ClientActiveXCore* → *RDPClient/Operational* to an .evtx, prints it
      per connection, then empties the log for the next run; elevated PowerShell for
      `-Clear`; untested on Windows so far). Analysis:
      `tests/lab/rdpcapture/decode.py … --summary` and `evtx_summary.py <file>.evtx`. Note
      per connection the button (*Connect* / *Reconnect*), whether mstsc was restarted,
      what mstsc showed, the times.
      For A, C and D the second factor is in the way: a lab account in
      `fastrdp_mfa_lab_keypress_users` (with `fastrdp_mfa_lab_keypress_ack`,
      [auth-matrix.md](auth-matrix.md#lab-keypress)) logs in with any 4 digits and Enter
      on the waiting screen instead (the waiting screen is still shown, which A5 is about).
      Not for B: reconnect grace needs a real second factor (lab logins never earn it).
- [ ] **Client build:** note the exact Windows build (`winver`, 26100.x) of the lab
      client: 24H2 builds before 26100.3194 (KB5051987) mishandle Bitmap Updates with
      several rectangles ([FreeRDP #10413](https://github.com/FreeRDP/FreeRDP/issues/10413),
      [a5-capture](a5-capture-2026-10-26.md#open-source-projects-2026-10-27)). If
      available, repeat connections 1 and 2 on a fully patched Windows 11 and with the
      Windows App.
- [ ] **I. FreeRDP 3.35.0 (0.7.16) with mstsc:** the proxy now runs on FreeRDP 3.35.0
      (changes since 3.33.0 in [vendoring.md](vendoring.md)); e2e passes with FreeRDP
      clients only. mstsc on Windows 11, defaults:
      1. A TLS login with the waiting screen (code field or web approval), a Kerberos NLA
         login (with AD: user-to-user, K10) and, if set up, a smart card login: each
         reaches its desktop.
      2. The desktop picker and the code field take mstsc's keys (one round of
         [lab-waiting-screen-input.md §4](lab-waiting-screen-input.md) R1 and F1).
      3. A5 still fixed: connection 1 into the session, X, *Connect* again in the same
         window: the waiting screen, not black. The proxy journal of connection 2 now
         shows FreeRDP's `Input event before activation, ignoring` for mstsc's input
         burst (expected, harmless); note how many.
      4. Session end: since 0.7.13 the proxy's Disconnect Provider Ultimatum says
         "provider initiated", before always "user requested" (FreeRDP #13873,
         [rdp-spec-conformance.md](rdp-spec-conformance.md#5-session-end-refusals-and-error-info)).
         Log out inside the session, and separately let the back-end end it
         (`loginctl terminate-session`): note mstsc's message and whether it stays open
         (compare item H step 5), and the error code in mstsc's event log.
      5. X in the connection bar during a session: mstsc's own disconnect dialog
         (Shutdown Request Denied, `patches/freerdp/0008`, refreshed for 3.35.0).
      6. Memory (`patches/freerdp/0011`, the client context leak of 3.34.2): `VmRSS` in
         `/proc/$(systemctl show -p MainPID --value fastrdp-proxy)/status` after the first
         login and logout, and again after ten more: no steady growth per connection.
- [ ] **J. xrdp 0.10.7 (0.7.16) with mstsc,** xfce, defaults:
      1. Login, X, reconnect to the running session, logout. `/etc/xrdp/xrdp.ini` sets
         `runtime_user` and `runtime_group` (mandatory since 0.10.7); `ps -o user,pid,args
         -C xrdp` shows the listener as root and the connection's process as `xrdp`.
      2. Resize (GFX resizing is reworked): resize the mstsc window and switch to full
         screen and back, if mstsc's dynamic resolution works through the proxy: the
         desktop follows, no resize loop, no black screen. Note it if nothing resizes.
      3. A9 and A10 again, before items D, E and G: do the stale rectangles and the black
         desktop without GFX still occur with 0.10.7? The findings so far are from
         0.10.6.1.
- [ ] **H. A5 mitigations** (0.7.11: three; since 0.7.13 two, both on by default;
      [a5-capture](a5-capture-2026-10-26.md#mitigations-in-0711-2026-10-28),
      [auth-matrix.md](auth-matrix.md#mstsc-reconnects-backlog-a5)):
      1. Defaults (both on), GNOME or xfce: connection 1 into the session. If the first
         login already fails or stays black after the hand-over, mstsc refuses the
         back-end's second Graphics channel: `fastrdp_proxy_waiting_screen_gfx: false`,
         deploy, repeat. Then X and *Connect* again in the same mstsc window: the panel,
         or still black?
      2. Proxy log per connection: `waiting screen over GFX: Graphics channel open in N ms`
         or the fallback with its reason (`waiting screen as Bitmap Updates, not over GFX:
         …`, `waiting screen over GFX not possible …`); note the delay before the broker
         request.
      3. The Windows App (macOS, iOS) and Remmina, two connections each: the panel over
         GFX (or the logged fallback), and the second connection not black.
      4. Isolation, each in its own run with the other on:
         `fastrdp_proxy_waiting_screen_gfx: false`, `fastrdp_proxy_logon_notify: false`
         (deploy, restart mstsc): which switch makes connection 2 black again. Also note
         mstsc's connection history after a login (`fastrdp_proxy_logon_notify`).
         (0.7.11 had a third switch, the self-redirection; the 2026-10-29 run below
         showed it did not help, and 0.7.13 removed it.)
      5. First result (2026-10-29, 0.7.11, all three on): mstsc closes when the session ends, after a
         logout and after X alike, so step 1's *Connect* in the same window no longer
         happens ([a5-capture](a5-capture-2026-10-26.md#first-0711-result-2026-10-29)).
         - Exit or crash: Event Viewer → Windows Logs → Application, at that time,
           *Application Error* (1000) or *Windows Error Reporting* (1001) for `mstsc.exe`
           means a crash; nothing means a normal exit.
         - [x] Cause: `fastrdp_proxy_logon_notify: false`, deploy, end a session. mstsc back at
           its *Connect* dialog means the logon notification is the cause. Done
           2026-10-29: mstsc stays open, and the second *Connect* in the same window is
           not black, so `WaitingScreenGfx` or `SelfRedirect` fixes A5.
         - [x] Which of the two: done 2026-10-29 from the journal of the same run.
           Connection 3 (20:21:40) was not redirected (30 s limit) and had only the GFX
           waiting screen, and was fine: `WaitingScreenGfx` fixes A5. The redirected
           connection sent the same input burst again, so the redirection does not
           clear mstsc's state ([a5-capture](a5-capture-2026-10-26.md#first-0711-result-2026-10-29)).
         - Confirmation: `fastrdp_proxy_logon_notify: false` and
           `fastrdp_proxy_waiting_screen_gfx: false`: connection 2 should be black
           again. With `fastrdp_proxy_logon_notify` on, the
           proxy journal shows `... not forwarded: the proxy sent the client a logon
           notification` when the back-end's own notice came second.
         - With it on again, black or not: a saved .rdp file twice (log out in between);
           two sessions in a row; mstsc's automatic reconnect after a short network drop
           (cable or Wi-Fi off for about 10 s, or the laptop lid), the remaining
           same-process path.
- [ ] **A. GFX off, repeated with evidence:** `[Channels] GFX=false` in
      `/etc/fastrdp/proxy.ini`, proxy restart (the next role run puts it back), xfce
      desktop: connection 1 into the session (a black desktop is fine), X, connection 2.
      Check mstsc's event log for **1401/1402 during connection 1**:
      - none, and connection 2 black: GFX is **not** the trigger, a session as such is;
        continue with C.
      - none, and the panel on connection 2: GFX is the trigger; backlog A8 is the fix.
      - 1401 present: mstsc used GFX anyway, the test does not count (and A10 likely has
        the same cause); bring the capture.
      Then **after the black connection 2, *Connect* again in the very same window** (do
      not close mstsc) and note the process id of each connection in the event log: a
      panel there means a connection without a session clears mstsc's state (the basis of
      the self-redirection idea, dropped in 0.7.13, [a5-capture](a5-capture-2026-10-26.md#spec-check-2026-10-27));
      black again means only a new mstsc process does. With item G's codec settings the
      xfce desktop of connection 1 is probably visible too.
- [ ] **B. Reconnect grace (mitigation, any cause):** `fastrdp_mfa_reconnect_grace: 900`
      in `lab.yml`, deploy, GNOME: connection 1 approve, X, connection 2 within 15 min
      from the same client. Expected: no waiting for the second factor, the desktop
      directly (broker log `second factor skipped: reconnect grace`). Note whether the
      short session-start screen is black and whether the desktop then appears.
- [ ] **C. Which part of the session leaves mstsc broken** (only if A rules GFX out):
      repeat connection 1 → X → connection 2 with mstsc's *Local Resources* reduced step by
      step, mstsc restarted each time: (1) clipboard, printers, drives and devices off;
      (2) also *Remote audio: Do not play* and recording off; (3) connection 1 X'ed right
      after the desktop appears versus after a minute. The step at which connection 2
      shows the panel names the channel; the decoded captures
      (`tests/lab/rdpcapture/decode.py`) of connection 1 show what it opened.
- [ ] **D. A9 reach (xfce glitches):** mstsc from a physical Windows PC with a GPU to the
      xfce desktop: event 1401 `AvcEnabled=1` means xrdp uses H.264 there and the
      RemoteFX Progressive glitches do not occur (check `Matched H264 mode` in
      `/var/log/xrdp.log`); note whether windows leave stale rectangles.
- [ ] **E. A9: capture or encoder?** First without a rebuild, the quality profile: the
      lab's mstsc asks for auto-detection and gets `fastrdp_xrdp_autodetect_profile`
      (default `wan`: xrdp's `lq` quantization). Run the A9 repro (moving windows over each
      other for a minute, mstsc with `AvcEnabled=0` or `xfreerdp3 /gfx:progressive`;
      `xrdp.log`: `gfx rfx pro`) once with `fastrdp_xrdp_autodetect_profile: lan`
      (`std`, the finest) and once with `modem` (`ulq`, the coarsest); deploy and a new
      session each (log out first); the broker logs `connection type … towards xrdp`.
      Much stronger glitches with `modem` point at lossy coding of wrong tile content (the
      zero fill below), the same strength at lost or skipped tiles.
      Then the lab builds (`fastrdp_install_method: build` only; each toggle rebuilds xrdp
      and xorgxrdp on deploy, then a new session):
      1. `fastrdp_xorgxrdp_lab_gfxpro_fill_tiles: true` (`patches/xorgxrdp-lab/0002`, since
         0.7.10): a partially changed 64×64 tile is converted whole from the screen instead of the
         changed parts on a zero tile (dark green in YUV) that the lossy encoder smears
         into the visible pixels. The main suspect of the spec check
         ([a5-capture](a5-capture-2026-10-26.md#spec-check-2026-10-27), A9).
         - clean: the zero fill is the cause; report to xorgxrdp with this result
           ([upstream.md §12](upstream.md#12-xrdp--xorgxrdp-stale-tiles-with-gfx-remotefx-progressive-backlog-a9))
           and consider carrying 0002 in the vendored series.
         - the same glitches: go on with 2.
      2. `fastrdp_xorgxrdp_lab_gfxpro_fill_tiles: false`,
         `fastrdp_xorgxrdp_lab_gfxpro_no_tile_skip: true` (`patches/xorgxrdp-lab/0001`):
         every damaged tile is sent instead of skipping tiles whose hash matches the last
         capture.
         - clean: the tile skip (or a stored hash that goes stale) is the cause; report
           it to xorgxrdp.
         - the same glitches: neither capture suspect; the encoder (xrdp/librfxcodec) or
           the client's progressive decoding; report to xrdp.
      Both variables at once are possible (if 1 and 2 each only help partly). Note the
      CPU load of xrdp and Xorg compared with the normal build. Set the variables back to
      `false` and deploy afterwards (rebuilds the normal variant).
- [ ] **F. A5: the dynamic channels blocked** (after A, if A says "a session as such"):
      in `/etc/fastrdp/proxy.ini` `[Channels] Passthrough=drdynvc` (with
      `PassthroughIsBlacklist=true`, as shipped; `GFX`, `AudioInput`, `AudioOutput`,
      `VideoRedirection`, `CameraRedirection`, `[Input] Multitouch` and (FreeRDP ≥ 3.34.2)
      `[Input] Mouse` must stay `true`,
      otherwise the proxy intercepts drdynvc anyway and the block does nothing), proxy
      restart, xfce with item G's codec settings: connection 1 into the session, X,
      connection 2. Evidence that the block held: no 1401/1402 in the event log and no
      DVC in `decode.py --summary` for connection 1. Connection 2 black: the dynamic
      channels are not it (the hand-over itself, or the static channels: item C);
      the panel: something on a dynamic channel (GFX or another) leaves mstsc broken.
- [ ] **G. A10: xfce black without GFX, codecs off:** `[Channels] GFX=false` and
      `[Codecs] RFX=false`, `NSC=false` in `/etc/fastrdp/proxy.ini`, proxy restart, xfce.
      xrdp then sends plain bitmap updates instead of RemoteFX/NSCodec surface bits
      (surface bits). The desktop visible: A10 is the codec path (the
      proxy announces RemoteFX and NSCodec to xrdp under its own codec ids, never
      translated to mstsc's; [backlog A10](backlog.md#sessions)). Still black: something
      else in xrdp's non-GFX output; bring the capture (with the key log) so mstsc's
      Confirm Active (codec list, surface commands) can be decoded. All three
      `proxy.ini` edits (A, F, G) are undone by the next deploy.
- [ ] Bring back: proxy and broker journals, captures, `ss` logs, key logs, mstsc's event
      logs, the notes.

## 2. Fixes of 0.7.5 / 0.7.6, packages of 0.7.12

- [ ] **Manual setup with the packages** (0.7.12: default configuration, `fastrdp-server`,
      `fastrdp-archive-keyring`; [manual-setup.md](manual-setup.md)), on a fresh
      Debian 13 or Ubuntu 26.04 VM without Ansible:
      1. `fastrdp-archive-keyring.deb` from the repository's start page, `apt install
         ./fastrdp-archive-keyring.deb`: `/etc/apt/sources.list.d/fast-rdp-server.sources`
         names `<codename>-stable`; `apt update` verifies the signature.
      2. `fastrdp-check-host --preflight` (before and after the domain join): every line
         `ok` or an expected `warn`; note false alarms.
      3. `apt install fastrdp-server`: `fastrdp-defaults status` lists every file as
         `fastrdp default`; `systemctl is-enabled fastrdp-firewall` → `enabled`;
         `nft list table inet fastrdp`; every other daemon disabled.
      4. The manual-setup sections up to *14 First connection*: a login from mstsc.
         Note every step that needed more than the doc says.
      5. Upgrade: change one default file (e.g. a comment in `/etc/xrdp/sesman.ini`),
         install the next build (testing or the next release): the file is kept,
         `fastrdp-defaults status` says `changed locally` and `fastrdp-defaults diff`
         shows the difference; if the new build ships a different default for it, apt
         prints `kept … (changed locally)` once.
- [ ] **Ansible host upgraded to 0.7.16:** `dpkg -l 'fast*'` after the deploy; on a host
      with `fastrdp_install_method: apt`, `fastrdp-defaults status` reports the
      Ansible-written files as `changed locally` (kept, never replaced).
- [ ] **A7** (X11 via xrdp): log in to xfce and to the wlroots desktop end to end. `ls -ld
      /run/xrdp/<uid>` shows group `xrdp`; no `Permission denied` in `/var/log/xrdp.log`.
- [ ] **A6** (GNOME beside X11): with an xfce session running, the picker marks xfce
      `(running)`; choosing GNOME is refused within seconds with a message naming the
      X11 session (no 90 s wait). Log out of xfce, then GNOME starts. The reverse: xfce
      while a GNOME session runs (record the result). Look for
      `xrdp session state unknown:` lines in the broker journal.
- [ ] **A4** (journal; since 0.7.15): the proxy logs through WLog's
      journald appender, from upstream since 3.33.1 (patch 0009 dropped), flushed after
      each message since 3.33.1-2 (`patches/freerdp/0010`). CI shows that the appender is
      compiled in (`build-freerdp.sh`) and delivers each line at once to a fake journald
      (`run_journald.sh`); this item shows that the installed service uses it under systemd.
      1. `systemctl show -p Environment fastrdp-proxy` lists `WLOG_APPENDER=JOURNALD` and
         `WLOG_JOURNALD_ID=fastrdp-proxy`.
      2. Priorities: `journalctl -u fastrdp-proxy -p warning` lists only WARN and ERROR
         lines. With the console appender it listed none (everything had priority info).
      3. Identifier: `journalctl -t fastrdp-proxy -o short-precise` finds the proxy's lines.
      4. Order and tearing: one login through the waiting screen (INFO and WARN lines
         mixed): lines in the order of their FreeRDP time stamps `[hh:mm:ss:mmm]`, no line
         cut and glued to another.
      5. Delay (0010): on an otherwise idle proxy, one login, then wait 5 minutes without
         other connections. Each line's journal time (`-o short-precise`) is within about a
         second of its FreeRDP time stamp, and the login's lines are there before the next
         connection. Lost lines: right after another login, `systemctl kill -s SIGKILL
         fastrdp-proxy` (a crash; a plain restart is no test, a clean exit flushes stdio
         even without 0010): the login's last lines are in the journal, then `systemctl
         start fastrdp-proxy`. A delay of seconds to minutes means the patch is not in the
         installed `libwinpr3` (`dpkg -l fastrdp-freerdp3`) or something else buffers
         (note the details; `run_journald.sh` passes in CI).
      Bring back: the journal of the login and the 5 minutes after it, once with
      `-o short-precise` and once with `-o verbose` (`PRIORITY`, `SYSLOG_IDENTIFIER` and
      the time fields of a few lines).

## 3. Sessions and host safety (per desktop: xfce, wlroots, gnome, plasma)

- [ ] **K1** TGT in the session, after a password login:
      `sudo tests/smoke/check-session-tgt.sh -s HTTP/<intranet> -s cifs/<fileserver> USER`
      as root, and the same script without `USER` in a session terminal.
- [ ] **K9** browsers: the K1 script's browser lines; on Ubuntu 26.04 and Debian 13
      Firefox SPNEGO against the intranet.
- [ ] **K2** `sudo fastrdpctl status` and `fastrdpctl tickets USER`: real `klist` output
      parsed, state `ok`; after a renewal the expiry has moved forward.
- [ ] **K4** reconnect with the password renews the TGT (expiry before/after in
      `fastrdpctl tickets`); with short test thresholds in
      `/etc/fastrdp/tgt-notify.conf`, the reminder appears once per threshold.
- [ ] **H1** `sudo tests/smoke/check-power-actions.sh USER ADMIN`; look at each desktop's
      menu (power entries hidden or greyed out); `systemctl poweroff` as the user is
      refused.
- [ ] **A1** audio: "play on this computer" and "record from this computer" in the
      client; `sudo tests/smoke/check-audio.sh USER`; play a sound and record a few
      seconds (mstsc, Windows App, xfreerdp3, browser). Plasma has no audio (expected).

## 4. Clients: picker and code field

Test plan: [lab-waiting-screen-input.md](lab-waiting-screen-input.md) §4 and the results
matrix in §5, for every client of §0.

- [ ] **A3** picker: keys, arrows + Enter, clicks, Esc, countdown; multi-monitor
      placement on one client.
- [ ] **W5** code field: R1, R3, I1, F1–F3, F6, F7, F9 and S1–S4; go / no-go per client
      as in that doc.
- [ ] Afterwards: §6 *After the lab* of that doc (credentials, `input_trace` off).

## 5. If the Windows lab is set up (otherwise next round)

- [ ] **K11** AD + mstsc smart card or WHfB: `kdc_evidence` in the broker journal, which
      SIDs and indicators arrive; the push is skipped only with a matching
      `kdc_evidence_as_mfa`.
- [ ] **K6** KDC proxy: mstsc via GPO (lab L12), AD as KDC, kpasswd through the proxy.
- [ ] **K8** `/remoteGuard` and `/restrictedAdmin` per [windows-clients.md](windows-clients.md) §7.
- [ ] **K3** SMB homes with a Windows and a Samba file server
      ([smb-kerberos-homes.md](smb-kerberos-homes.md)); reconnect identity on Debian's
      cifs-utils.
- [ ] **W1** approval notifications on iOS, Android and Windows devices.

## What to bring back

Per item: pass/fail, the journals named above (with `-o short-precise`), the client and
OS build, and a note of anything shown on screen that the logs do not record. Codes and
passwords stay out of the notes (input trace logs classes only).
