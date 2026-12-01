#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Marcel Ritter <marcel@linux-ng.de>
# End-to-end test of the fastrdp proxy module inside the real freerdp-proxy:
#
#   client --TLS--> proxy A (+fastrdp) --broker A--> proxy B (+fastrdp) --broker B--> (nowhere)
#
# Proxy B stands in for a back-end, so broker B records exactly what proxy A sent
# to the back-end: it must be the broker token, never the user's password.
#
# Needs: freerdp-proxy, freerdp3-dev, libcjson-dev, openssl, python3, gcc.
# SYSROOT=/path runs against FreeRDP extracted from .debs instead of the system;
# FREERDP_PREFIX=/opt/fastrdp against fastrdp's patched build (see freerdp-env.sh).
# The desktop picker checks need patches/freerdp/0007 (fastrdp-freerdp3 3.32.2-6); without
# it the module does not offer the picker and they fail. The Shutdown Request Denied checks
# need patches/freerdp/0008 (3.32.2-7), the reactivation's read-error check 0007 of 3.32.2-8.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SYSROOT=${SYSROOT:-}
LIBDIR=$SYSROOT/usr/lib/$(gcc -print-multiarch)
W=$(mktemp -d /tmp/fastrdp-e2e.XXXXXX)   # short path: AF_UNIX limit
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$W"' EXIT
export LD_LIBRARY_PATH="$LIBDIR:$LIBDIR/pulseaudio${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
# shellcheck source=tests/proxy-e2e/freerdp-env.sh
. "$HERE/freerdp-env.sh"

gcc -std=c11 -D_GNU_SOURCE -fPIC -shared -fvisibility=hidden -Wno-deprecated-declarations \
    "${INC[@]}" "$HERE/shim.c" -o "$W/shim.so" "${LNK[@]}" -lfreerdp-server-proxy3 -lfreerdp3 -lwinpr3 -lcjson
gcc -std=c11 -D_GNU_SOURCE -Wno-deprecated-declarations "${INC[@]}" "$HERE/client.c" -o "$W/client" \
    "${LNK[@]}" -lfreerdp-client3 -lfreerdp3 -lwinpr3
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj /CN=e2e -keyout "$W/key.pem" -out "$W/cert.pem" 2>/dev/null

cd "$W"
mkproxy() { # name port broker-socket [AllowTlsFrom [CertificatePolicy [more [FastRDP] lines]]]
cat > "$1.ini" <<EOT
[Server]
Host=127.0.0.1
Port=$2
[Target]
FixedTarget=false
CertificatePolicy=${5:-deny}
SmartcardAuth=false
[Channels]
GFX=true
; like production: pass every channel (incl. drdynvc/GFX) through
PassthroughIsBlacklist=true
Passthrough=
[Input]
Keyboard=true
Mouse=true
[Security]
ServerTlsSecurity=true
ServerNlaSecurity=false
ServerRdpSecurity=false
ClientTlsSecurity=true
ClientNlaSecurity=false
ClientRdpSecurity=false
ClientExtSecurity=false
ClientAllowFallbackToTls=false
[Plugins]
Modules=fastrdp
Required=fastrdp
[Certificates]
CertificateFile=$W/cert.pem
PrivateKeyFile=$W/key.pem
[FastRDP]
BrokerSocket=$3
Timeout=10
AllowTls=true
AllowTlsFrom=${4:-}
${6:-}
EOT
}
# A to D without the waiting screen (the module's default is WaitingScreen=true)
mkproxy a 23389 a.sock '127.0.0.0/8, ::1' deny WaitingScreen=false
mkproxy b 23390 b.sock '' deny WaitingScreen=false
# TLS logins only from addresses the e2e client does not have (web-only TLS, R3)
mkproxy c 23392 a.sock '192.0.2.0/24, 2001:db8::/32' deny WaitingScreen=false
# the module pins the back-end certificate itself and needs CertificatePolicy=deny
mkproxy d 23393 a.sock '127.0.0.0/8' allow WaitingScreen=false
# like A, with the waiting screen by default (no WaitingScreen key) and Status Info PDUs
# for clients that ask
mkproxy e 23394 a.sock '127.0.0.0/8' deny StatusInfo=true
# backlog A5 diagnostics, own fake broker (f.log) so the counts in a.log stay as they are:
# F reads the client during the whole wait (lab switch WaitingScreenObserve), G nobody does
mkproxy f 23395 f.sock '127.0.0.0/8' deny WaitingScreenObserve=true
mkproxy g 23396 f.sock '127.0.0.0/8' deny WaitingScreen=false
# H writes the front's TLS secrets (lab switch TlsKeyLogFile, backlog A5); C names a
# relative path, which costs the key log, not the login check
mkproxy h 23397 a.sock '127.0.0.0/8' deny "WaitingScreen=false
TlsKeyLogFile=$W/tls-keys.txt"
sed -i 's/^AllowTlsFrom=.*/&\nTlsKeyLogFile=tls-keys-relative.txt/' c.ini
# I reactivates the client before the waiting screen (lab switch WaitingScreenReactivate,
# backlog A5); its own fake broker as for F
mkproxy i 23398 f.sock '127.0.0.0/8' deny WaitingScreenReactivate=true
# backlog A5 fixes, own fake broker (j.log): J with both on (WaitingScreenGfx, LogonNotify,
# the defaults), K with both off
mkproxy j 23399 j.sock '127.0.0.0/8' deny
mkproxy k 23400 j.sock '127.0.0.0/8' deny "WaitingScreenGfx=false
LogonNotify=false"
# FreeRDP 3.34's handshake timeout ([Server] HandshakeTimeout) runs until PostConnect returns,
# which is after the module's broker wait. Own fake broker (l.log), its targets a closed port:
# L allows 2.5 s, less than the 8 s MFA push of 'pushwait'; M 12 s, more
mkproxy l 23401 l.sock '127.0.0.0/8' deny WaitingScreen=false
mkproxy m 23402 l.sock '127.0.0.0/8' deny WaitingScreen=false
sed -i 's/^Port=23401$/&\nHandshakeTimeout=2500/' l.ini
sed -i 's/^Port=23402$/&\nHandshakeTimeout=12000/' m.ini
# proxy B is proxy A's back-end and presents cert.pem: its fingerprint goes into the targets
E2E_CERT_SHA256=$(openssl x509 -in cert.pem -outform DER | sha256sum | cut -d' ' -f1)
export E2E_CERT_SHA256
# the pending login's id the fake broker puts into the QR code (<approval URL>?login=<id>)
export E2E_LOGIN_ID=k3Jq9vX2-PzR7wLm0aTb_Q
python3 "$HERE/fake_broker.py" a.sock a.log 23390 > a.out 2>&1 &
python3 "$HERE/fake_broker.py" b.sock b.log 23391 > b.out 2>&1 &
python3 "$HERE/fake_broker.py" f.sock f.log 23390 > f.out 2>&1 &
python3 "$HERE/fake_broker.py" j.sock j.log 23390 > j.out 2>&1 &
python3 "$HERE/fake_broker.py" l.sock l.log 1 > l.out 2>&1 &
# connection state transitions (core.rdp DEBUG) show whether multitransport was offered
WLOG_FILTER="com.freerdp.core.rdp:DEBUG" LD_PRELOAD="$W/shim.so" "$PROXY" a.ini > proxy-a.log 2>&1 &
LD_PRELOAD="$W/shim.so" "$PROXY" b.ini > proxy-b.log 2>&1 &
LD_PRELOAD="$W/shim.so" "$PROXY" c.ini > proxy-c.log 2>&1 &
LD_PRELOAD="$W/shim.so" "$PROXY" d.ini > proxy-d.log 2>&1 &
WLOG_FILTER="proxy.modules.fastrdp:DEBUG" LD_PRELOAD="$W/shim.so" "$PROXY" e.ini > proxy-e.log 2>&1 &
LD_PRELOAD="$W/shim.so" "$PROXY" f.ini > proxy-f.log 2>&1 &
LD_PRELOAD="$W/shim.so" "$PROXY" g.ini > proxy-g.log 2>&1 &
(umask 022 && LD_PRELOAD="$W/shim.so" exec "$PROXY" h.ini > proxy-h.log 2>&1) &
LD_PRELOAD="$W/shim.so" "$PROXY" i.ini > proxy-i.log 2>&1 &
for p in j k l m; do LD_PRELOAD="$W/shim.so" "$PROXY" $p.ini > proxy-$p.log 2>&1 & done
for _ in $(seq 50); do grep -q ready a.out b.out f.out j.out l.out 2>/dev/null && (exec 3<>/dev/tcp/127.0.0.1/23390) 2>/dev/null &&
    (exec 3<>/dev/tcp/127.0.0.1/23399) 2>/dev/null && (exec 3<>/dev/tcp/127.0.0.1/23400) 2>/dev/null &&
    (exec 3<>/dev/tcp/127.0.0.1/23392) 2>/dev/null && (exec 3<>/dev/tcp/127.0.0.1/23393) 2>/dev/null &&
    (exec 3<>/dev/tcp/127.0.0.1/23394) 2>/dev/null && (exec 3<>/dev/tcp/127.0.0.1/23395) 2>/dev/null &&
    (exec 3<>/dev/tcp/127.0.0.1/23396) 2>/dev/null && (exec 3<>/dev/tcp/127.0.0.1/23397) 2>/dev/null &&
    (exec 3<>/dev/tcp/127.0.0.1/23398) 2>/dev/null && (exec 3<>/dev/tcp/127.0.0.1/23401) 2>/dev/null &&
    (exec 3<>/dev/tcp/127.0.0.1/23402) 2>/dev/null && break; sleep 0.2; done

E2E_CLIENT_ADDRESS=203.0.113.7 timeout 20 ./client 127.0.0.1 23389 alice good fastrdp:gnome >/dev/null 2>&1 || true
timeout 20 ./client 127.0.0.1 23389 mallory bad "" > mallory.out 2>&1 || true
# certificate pinning in the format fastrdp-webgate gives guacd (sha256:aa:bb:...)
FP="sha256:$(openssl x509 -in cert.pem -noout -fingerprint -sha256 | sed 's/^.*=//' | tr 'A-F' 'a-f')"
E2E_CERT_FP="$FP" timeout 20 ./client 127.0.0.1 23389 pinned good "" >/dev/null 2>&1 || true
E2E_CERT_FP="sha256:00:11:22" timeout 20 ./client 127.0.0.1 23389 wrongpin good "" >/dev/null 2>&1 || true
# refusals: Set Error Info codes ([MS-RDPBCGR] 2.2.5.1.1) the client receives
for r in nogroup mfafail mfatimeout newreason nobackend oldbackend; do
    timeout 20 ./client 127.0.0.1 23389 "$r" "$r" "" > "$r.out" 2>&1 || true
done
timeout 20 ./client 127.0.0.1 23389 deadport deadport "" > deadport.out 2>&1 || true
# back-end certificate pin: another certificate than the broker's, or none from the broker
timeout 20 ./client 127.0.0.1 23389 badcert good "" > badcert.out 2>&1 || true
timeout 20 ./client 127.0.0.1 23389 nocert good "" > nocert.out 2>&1 || true
# a proxy.ini with CertificatePolicy=allow would accept what the pin refused: no routing
timeout 20 ./client 127.0.0.1 23393 allowpolicy good "" > allowpolicy.out 2>&1 || true
# RemoteApp (INFO_RAIL) is not offered; a smartcard PIN on the TLS path is never forwarded
E2E_RAIL=1 timeout 20 ./client 127.0.0.1 23389 railuser good "" > rail.out 2>&1 || true
E2E_SC_PIN=1 timeout 20 ./client 127.0.0.1 23389 pinuser 1234 "" > pin.out 2>&1 || true
# connection type towards the back-end (xrdp's encoder profile): the broker's choice, or
# the client's when the broker sends none or an unknown one
timeout 20 ./client 127.0.0.1 23389 lanuser good "" >/dev/null 2>&1 || true
timeout 20 ./client 127.0.0.1 23389 bogususer good "" >/dev/null 2>&1 || true
E2E_CONNECTION_TYPE=2 timeout 20 ./client 127.0.0.1 23389 slowuser good "" >/dev/null 2>&1 || true
# Remote Credential Guard required (mstsc /remoteGuard) but not offered: the proxy answers
# with a negotiation response without REDIRECTED_AUTHENTICATION_MODE_SUPPORTED instead of
# dropping the TCP connection (patches/freerdp/0002), the client gives up on its own
E2E_REMOTE_GUARD=1 timeout 20 ./client 127.0.0.1 23389 rcguser good "" > rcg.out 2>&1 || true
# TLS login from an address outside AllowTlsFrom: refused before the broker
timeout 20 ./client 127.0.0.1 23392 outsider good "" > outsider.out 2>&1 || true
# TLS key log (proxy H): one login that reaches the back-end (proxy B, also over TLS)
timeout 20 ./client 127.0.0.1 23397 keyloguser good "" > keylog.out 2>&1 || true
# Handshake timeout (proxies L, M): an MFA push of 8 s, in the background until the checks;
# the clients stay up 11 s (default 4 s would end the long wait from the client side)
hs=()
E2E_KEEP_S=11 timeout 20 ./client 127.0.0.1 23401 pushwait good "" > hs-short.out 2>&1 & hs+=($!)
E2E_KEEP_S=11 timeout 20 ./client 127.0.0.1 23402 pushwait good "" > hs-long.out 2>&1 & hs+=($!)
# The user closes the client while the broker waits for an MFA push (fake broker: 8 s).
# The proxy must drop the broker request at once, not when the broker answers.
E2E_GIVE_UP_S=1 timeout 20 ./client 127.0.0.1 23389 pushwait good "" > pushwait.out 2>&1 || true
for _ in $(seq 50); do grep -q '"pushwait"' a.log 2>/dev/null && break; sleep 0.2; done
# The user clicks the X in mstsc's connection bar during the session: mstsc sends a Shutdown
# Request ([MS-RDPBCGR] 1.3.1.4.1). The fake brokers hold 'holdsession' for 3 s each, so
# proxy A has accepted the client (its broker answered) while proxy B still holds the login;
# 4.5 s in, proxy A must deny the request and leave the disconnect to the client.
E2E_KEEP_S=10 E2E_SHUTDOWN_AT_MS=4500 timeout 30 ./client 127.0.0.1 23389 holdsession good "" > shutdown.out 2>&1 || true
# The back-end ends a running session (GNOME logout: gnome-remote-desktop sends Set Error
# Info and closes). Here proxy B accepts proxy A's client, then fails to reach its own
# back-end and closes with 0x400: proxy A forwards the code, then ends the front with
# Deactivate All, Set Error Info and a Disconnect Provider Ultimatum, not a bare close.
E2E_KEEP_S=6 timeout 30 ./client 127.0.0.1 23389 backendend good "" > backendend.out 2>&1 || true
# Waiting screen (proxy E): the broker's progress messages as Bitmap Updates while the
# login waits; the screen is dumped 1.5 s in (MFA panel with the QR code)
E2E_KEEP_S=10 E2E_STATUS_INFO=1 E2E_DUMP="$W/panel32.ppm" timeout 30 ./client 127.0.0.1 23394 progress good "" > ws32.out 2>&1 || true
E2E_KEEP_S=10 E2E_BPP=16 E2E_DUMP="$W/panel16.ppm" timeout 30 ./client 127.0.0.1 23394 progress good "" > ws16.out 2>&1 || true
E2E_KEEP_S=10 E2E_BPP=24 timeout 30 ./client 127.0.0.1 23394 progress good "" > ws24.out 2>&1 || true
E2E_KEEP_S=10 E2E_BPP=15 timeout 30 ./client 127.0.0.1 23394 progress good "" > ws15.out 2>&1 || true
# the same login through proxy A (WaitingScreen=false): no progress asked, no graphics
E2E_KEEP_S=10 E2E_STATUS_INFO=1 timeout 30 ./client 127.0.0.1 23389 progress good "" > ws-off.out 2>&1 || true
# a broker without progress messages, malformed and too many progress messages
E2E_KEEP_S=10 timeout 30 ./client 127.0.0.1 23394 oldbroker good "" > ws-old.out 2>&1 || true
E2E_KEEP_S=10 timeout 30 ./client 127.0.0.1 23394 badprogress good "" > ws-bad.out 2>&1 || true
E2E_KEEP_S=10 timeout 30 ./client 127.0.0.1 23394 floodprogress good "" > ws-flood.out 2>&1 || true
# the client gives up while the waiting screen shows the push
E2E_GIVE_UP_S=1 timeout 20 ./client 127.0.0.1 23394 pushwait good "" > ws-giveup.out 2>&1 || true
for _ in $(seq 50); do [ "$(grep -c '"pushwait"' a.log)" -ge 2 ] && break; sleep 0.2; done
# Backlog A5 diagnostics. Proxy F (WaitingScreenObserve) during an MFA wait (pushwait, 8 s):
# a Refresh Rect 1.5 s in repaints the whole desktop (at least 1024x768: 192 tiles), Suppress Output
# 2.7 s in stops the panel until the client allows output again, which repaints it all.
E2E_KEEP_S=7 E2E_REFRESH_AT_MS=1500 E2E_SUPPRESS_AT_MS=2700 timeout 30 ./client 127.0.0.1 23395 pushwait good "" > observe.out 2>&1 || true
# Proxy G reads nobody's input during the wait (waiting screen off): keys typed then stay
# unread, which the module reports at the end of the wait
E2E_KEEP_S=5 E2E_EARLY_KEYS=1,2,3 E2E_EARLY_AT_MS=0 timeout 30 ./client 127.0.0.1 23396 oldbroker good "" > unread.out 2>&1 || true
# Proxy I (WaitingScreenReactivate) during an MFA wait (fake broker: 'reactivate' like
# 'progress', 3.5 s): Deactivate All and Demand Active before the first panel tile, the
# panel after it, the login on to the back-end (which reactivates once more)
E2E_KEEP_S=8 timeout 30 ./client 127.0.0.1 23398 reactivate good "" > reactivate.out 2>&1 || true
# ... and with a GFX client: the reactivation first, then the Graphics channel
E2E_GFX=1 E2E_KEEP_S=8 timeout 30 ./client 127.0.0.1 23398 reactivate good "" > reactivate-gfx.out 2>&1 || true
# Backlog A5 fixes (proxies J, K; fake broker j.log). The waiting screen over GFX: a client
# with FreeRDP's drdynvc and rdpgfx channels gets the MFA panel (as 'reactivate': QR code,
# countdown, session start after 3.5 s) over the Graphics channel, which is closed before the
# hand-over; then one logon notification. Proxy K (both off): the same client gets
# Bitmap Updates and no logon notification.
E2E_GFX=1 E2E_KEEP_S=8 E2E_DUMP="$W/panelgfx.ppm" timeout 30 ./client 127.0.0.1 23399 reactivate good "" > gfx.out 2>&1 || true
E2E_GFX=1 E2E_KEEP_S=8 timeout 30 ./client 127.0.0.1 23400 reactivate good "" > gfx-off.out 2>&1 || true
# Input before the first Font List (like an mstsc that carries state over from its previous
# connection): FreeRDP 3.33 drops it before activation, the login goes on as for any client.
E2E_BURST=1 E2E_KEEP_S=4 timeout 30 ./client 127.0.0.1 23399 burst good "" > burst.out 2>&1 || true
# the desktop picker and the code field over GFX (proxy J)
E2E_GFX=1 E2E_KEEP_S=12 E2E_INPUT_AT_MS=4500 E2E_KEYS=2 timeout 30 ./client 127.0.0.1 23399 pickergfx good "" > pickergfx.out 2>&1 &
gfxpick=$!
E2E_GFX=1 E2E_KEEP_S=12 E2E_INPUT_AT_MS=4500 E2E_KEYS=1,2,3,4,5,6 timeout 30 ./client 127.0.0.1 23399 codegfx good "" > codegfx.out 2>&1 || true
wait $gfxpick || true
# Field report (A3/A5): the desktop picker with WaitingScreenObserve on (proxy F). Both read
# the client during the wait; the picker must show, take the key and hand the input back
E2E_KEEP_S=12 E2E_INPUT_AT_MS=4500 E2E_KEYS=2 timeout 30 ./client 127.0.0.1 23395 pickerobserve good "" > pickerobserve.out 2>&1 || true
# Desktop picker (proxy E): the fake broker prompts 1.5 s after the login (the MFA wait),
# the clients answer 4.5 s after connecting, in parallel. Keys typed before the prompt and
# a key released that went down before it do not count. With some 25 clients starting at
# once, CI hosts showed the prompt about 2 s after connecting: answers at 2.5 s
# sometimes came before it and were dropped as early keys (pickerearly, 2026-10-31).
picker() { # user [VAR=value ...]
    local u=$1; shift
    env E2E_KEEP_S=12 E2E_INPUT_AT_MS=4500 "$@" timeout 30 ./client 127.0.0.1 23394 "$u" good "" > "$u.out" 2>&1 || true
}
pids=()
picker pickerdigit E2E_KEYS=2 & pids+=($!)
picker pickerkeys E2E_KEYS=down,down,enter & pids+=($!)
picker pickeresc E2E_KEYS=down,esc & pids+=($!)
picker pickertimeout & pids+=($!)
picker pickermoved E2E_KEYS=down & pids+=($!)
picker pickerclick E2E_CLICK=+1 & pids+=($!)
picker pickerearly E2E_EARLY_KEYS=3,enter,d4 E2E_KEYS=r4,u2 & pids+=($!)
picker pickerkeypad E2E_NUMLOCK=1 E2E_KEYS=kp3 & pids+=($!)
picker pickergone E2E_GIVE_UP_S=4 & pids+=($!)
# a Shutdown Request while the picker shows (no session yet): the proxy closes at once
picker pickershutdown E2E_SHUTDOWN_AT_MS=4500 & pids+=($!)
# static channel data read during the picker: passed on below the module's cap (4 MiB),
# the login abandoned above it (the proxy's queue for the back-end has no limit)
picker pickerchan E2E_CHANNEL_DATA=65536 E2E_KEYS=2 & pids+=($!)
picker pickerflood E2E_CHANNEL_DATA=6291456 & pids+=($!)
# proxy A has the waiting screen switched off: no picker offered, the login goes on as before
E2E_KEEP_S=6 timeout 30 ./client 127.0.0.1 23389 pickeroff good "" > pickeroff.out 2>&1 & pids+=($!)
# Code field ([mfa] code_or_web, backlog W5 (b); proxy E): the fake broker prompts 1.5 s after
# the login with a field for 6 digits (codeenter: until Enter) and takes 123456; the clients
# type 4.5 s after connecting, a second batch at 7 s (not 2.5 and 5 s: the prompt came about
# 2 s after connecting on CI hosts, as for the picker). They stay 16 s: after a code that is
# not accepted the broker still listens CODE_STRAY (5) s for codes typed too late.
code() { # user [VAR=value ...]
    local u=$1; shift
    env E2E_KEEP_S=16 E2E_INPUT_AT_MS=4500 E2E_INPUT2_AT_MS=7000 "$@" \
        timeout 30 ./client 127.0.0.1 23394 "$u" good "" > "$u.out" 2>&1 || true
}
code codeok E2E_KEYS=1,2,3,4,5,6 & pids+=($!)
code codewrong E2E_KEYS=6,5,4,3,2,1 E2E_KEYS2=1,2,3,4,5,6 & pids+=($!)
# keys typed before the prompt do not count; keypad with NumLock, Backspace, Enter
code codeenter E2E_EARLY_KEYS=9,9 E2E_NUMLOCK=1 E2E_KEYS=kp1,kp2,kp3,kp4,kp5,kp7,bksp,kp6,enter & pids+=($!)
code codeunicode E2E_KEYS=u1,u2,u3,u4,u5,u6 & pids+=($!)
# the approval page answers 1.5 s after the prompt (3.5 to 5 s after connecting), the code
# is typed after that, still inside the broker's 5 s for stray codes
code codeweb E2E_KEYS=1,2,3,4,5,6 E2E_INPUT_AT_MS=6500 & pids+=($!)
# a wrong code, then too many: the broker's next prompt has no field, the retyped code stays
code codelock E2E_KEYS=6,5,4,3,2,1 E2E_KEYS2=1,2,3,4,5,6 & pids+=($!)
# proxy A without the waiting screen: no field offered
E2E_KEEP_S=6 E2E_KEYS=1,2,3,4,5,6 timeout 30 ./client 127.0.0.1 23389 codeoff good "" > codeoff.out 2>&1 & pids+=($!)
wait "${pids[@]}" "${hs[@]}"
sleep 1

fail=0
expect() { # description python-expression-over(a,b) [python-expression shown on failure]
    local detail
    if detail=$(python3 - "$2" "${3:-}" <<'PY'
import json, sys
load = lambda f: [json.loads(l) for l in open(f)] if __import__("os").path.exists(f) else []
a, b = load("a.log"), load("b.log")
la = [r for r in a if r["op"] == "login"]
lb = [r for r in b if r["op"] == "login"]
ct = lambda logins, user: [r.get("connection_type") for r in logins if r["user"] == user]
pw = [r for r in a if r["op"] == "pushwait"]
pr = lambda user: [r for r in a if r["op"] == "progresswait" and r["user"] == user]
pc = {r["user"]: r for r in a if r["op"] == "pickerchoice"}
hold = lambda log: [r for r in log if r["op"] == "holdwait"]
sid = lambda user: [r["session_id"] for r in la if r["user"] == user]
cc = {r["user"]: r for r in a if r["op"] == "codeentry"}
codes = lambda user: [c.get("code") for c in cc.get(user, {}).get("codes", [])]
chose = lambda user: (pc[user].get("line") or {}).get("desktop", "none") if pc.get(user, {}).get("line") else "none"
sent = lambda user: [l.split("client: ")[-1].strip() for l in open(user + ".out") if "sent keys" in l] if __import__("os").path.exists(user + ".out") else []
if eval(sys.argv[1]):
    sys.exit(0)
if sys.argv[2]:
    print(eval(sys.argv[2]))
sys.exit(1)
PY
    )
    then echo "ok   $1"; else echo "FAIL $1${detail:+ ($detail)}"; fail=1; fi
}
expect "front broker saw the expected logins"         'len(la) == 48'
expect "pinned certificate accepted, wrong pin refused" '[r["user"] for r in la][:3] == ["alice", "mallory", "pinned"]'
expect "RemoteApp and TLS smartcard-PIN logins never reached the broker" 'not any(r["user"] in ("railuser", "pinuser") for r in la)'
expect "front login carries TLS credentials + hints"   'la[0]["method"] == "tls" and la[0]["user"] == "alice" and la[0]["password"] == "good" and la[0]["desktop_hint"] == "fastrdp:gnome" and (la[0]["width"], la[0]["height"]) == (2560, 1440)'
expect "client address is the socket peer, not the claimed one" 'la[0]["client_address"] == "127.0.0.1"'
expect "TLS logins carry no KDC evidence"              'not any("kdc_evidence" in r for r in la + lb)'
# 41 logins reach proxy B: 31 through proxy A, the unread-keys login through proxy G, the
# picker login through proxy F, the key-log login through proxy H, the reactivated logins
# through proxy I (2), the GFX logins through proxies J and K, the login with input before
# the first Font List (J), the picker and code field logins over GFX (J)
expect "back-end received the token, not the password" 'len(lb) == 41 and all(r["password"] == "fastrdp1:TOKEN" for r in lb) and lb[0]["user"] == "alice"'
expect "client shell request not forwarded"            'lb[0]["desktop_hint"] is None'
expect "refused login never reached the back-end"      'all(r["user"] != "mallory" for r in lb)'
expect "back-end with the broker's certificate reached (pin matched)" 'any(r["user"] == "alice" for r in lb)'
expect "back-end certificate not the broker's, or no fingerprint: back-end never got the login" \
    'any(r["user"] == "badcert" for r in la) and any(r["user"] == "nocert" for r in la) and not any(r["user"] in ("badcert", "nocert") for r in lb)'
expect "CertificatePolicy=allow: login never reached the broker" 'not any(r["user"] == "allowpolicy" for r in la)'
expect "front login carries the client's connection type" 'ct(la, "alice") == [7] and ct(la, "slowuser") == [2]'
expect "connection type from the broker reaches the back-end" 'ct(lb, "lanuser") == [6]'
expect "no or unknown broker connection type: client's kept" 'ct(lb, "alice") == [7] and ct(lb, "bogususer") == [7] and ct(lb, "slowuser") == [2]'
expect "session end reported to the broker"           'any(r["op"] == "end" and r["session_id"] == la[0]["session_id"] for r in a)'
expect "TLS login outside AllowTlsFrom never reached the broker" 'not any(r["user"] == "outsider" for r in la)'
expect "Remote Credential Guard required: login never reached the broker" 'not any(r["user"] == "rcguser" for r in la)'
expect "client gone during the MFA wait: broker connection closed early" \
    'len(pw) == 2 and pw[0]["closed"] and pw[0]["waited"] < 4 and not pw[0]["asked"]'
expect "... also while the waiting screen shows the push"  'pw[1]["asked"] and pw[1]["closed"] and pw[1]["waited"] < 4'
expect "WaitingScreen (default): login asks for progress and sends the keyboard layout" \
    'all(r.get("progress") == 1 and isinstance(r.get("keyboard_layout"), int) for r in la if r["user"] in ("oldbroker", "badprogress", "floodprogress"))'
expect "WaitingScreen=false: no progress asked"          '[r["asked"] for r in pr("progress")] == [True] * 4 + [False] and ["progress" in r for r in la if r["user"] == "progress"] == [True] * 4 + [False] and "progress" not in la[0]'
expect "waiting screen logins reached the back-end (old broker, malformed progress too)" \
    '[r["user"] for r in lb].count("progress") == 5 and any(r["user"] == "oldbroker" for r in lb) and any(r["user"] == "badprogress" for r in lb)'
expect "too many progress messages: login refused, back-end never reached" 'not any(r["user"] == "floodprogress" for r in lb)'
expect "picker offered with the waiting screen, not without" \
    'all(r.get("picker") == 1 for r in la if r["user"].startswith("picker") and r["user"] != "pickeroff") and "picker" not in [r for r in la if r["user"] == "pickeroff"][0] and not pc["pickeroff"]["asked"]'
expect "picker: top-row digit 2"                     'chose("pickerdigit") == "gnome"'
expect "picker: Down Down Enter"                      'chose("pickerkeys") == "plasma"'
expect "picker: Esc answers null (the broker's default)" 'pc["pickeresc"].get("line") == {"op": "choice", "desktop": None}'
expect "picker: countdown over, nothing pressed: null after the timeout" \
    'pc["pickertimeout"].get("line") == {"op": "choice", "desktop": None} and 5.5 <= pc["pickertimeout"].get("waited", 0) < 8'
expect "picker: countdown over after a move: the selected row" 'chose("pickermoved") == "gnome" and pc["pickermoved"].get("waited", 0) >= 5.5'
expect "picker: click on the row below the default"   'chose("pickerclick") == "gnome"'
expect "picker: keys from before the prompt ignored, Unicode 2 counts" 'chose("pickerearly") == "gnome"'
expect "picker: keypad 3 with NumLock"                'chose("pickerkeypad") == "plasma"'
expect "picker: client gone during the picker: broker connection closed" \
    'pc["pickergone"]["closed"] and pc["pickergone"].get("line") is None and pc["pickergone"].get("waited", 9) < 4'
expect "picker: channel data below the cap passed on, the choice counts" 'chose("pickerchan") == "gnome"'
expect "picker: channel data above the cap: login abandoned, broker connection closed" \
    'pc["pickerflood"]["closed"] and pc["pickerflood"].get("line") is None'
expect "picker: chosen logins reached the back-end, the abandoned one not (pickerobserve: proxy F)" \
    'sorted(r["user"] for r in lb if r["user"].startswith("picker")) == sorted(["pickerdigit", "pickerkeys", "pickeresc", "pickertimeout", "pickermoved", "pickerclick", "pickerearly", "pickerkeypad", "pickerchan", "pickeroff", "pickerobserve", "pickergfx"])'
expect "code field offered with the waiting screen, not without" \
    'all(r.get("code_entry") == 1 for r in la if r["user"].startswith("code") and r["user"] != "codeoff") and "code_entry" not in [r for r in la if r["user"] == "codeoff"][0] and not cc["codeoff"]["asked"]'
expect "code field: six top-row digits sent as one code" 'codes("codeok") == ["123456"] and cc["codeok"]["accepted"]'
expect "code field: a wrong code, a new field, then the right code" \
    'codes("codewrong") == ["654321", "123456"] and cc["codewrong"]["accepted"]'
expect "code field until Enter: keys from before the prompt ignored, keypad with NumLock, Backspace" \
    'codes("codeenter") == ["123456"] and cc["codeenter"]["accepted"]' '(cc.get("codeenter"), sent("codeenter"))'
expect "code field: Unicode digits"                    'codes("codeunicode") == ["123456"] and cc["codeunicode"]["accepted"]'
expect "code field closed by the approval page: a code typed then never reaches the broker" \
    'cc["codeweb"]["codes"] == [] and not cc["codeweb"]["closed"]'
expect "code field gone after too many wrong codes: the retyped code never reaches the broker" \
    'codes("codelock") == ["654321"] and not cc["codelock"]["closed"]'
expect "code field: every code login reached the back-end" \
    'sorted(r["user"] for r in lb if r["user"].startswith("code")) == ["codeenter", "codegfx", "codelock", "codeoff", "codeok", "codeunicode", "codeweb", "codewrong"]' \
    'sorted(r["user"] for r in lb if r["user"].startswith("code"))'
expect "Shutdown Request during the session: session end reported, back-end connection closed" \
    'hold(a)[0]["closed"] is False and hold(b)[0]["closed"] and hold(b)[0]["waited"] < 2.9 and any(r["op"] == "end" and r["session_id"] in sid("holdsession") for r in a)'
expect "Shutdown Request during the picker: login abandoned, broker connection closed" \
    'pc["pickershutdown"]["closed"] and pc["pickershutdown"].get("line") is None'
errinfo() { # description client-output expected-code
    if grep -q "errinfo=$3" "$2"; then echo "ok   $1"; else echo "FAIL $1 ($(grep errinfo "$2"))"; fail=1; fi
}
errinfo "refused password: ERRINFO_SERVER_DENIED_CONNECTION"                     mallory.out    0x00000007
errinfo "not in an allowed group: ERRINFO_SERVER_INSUFFICIENT_PRIVILEGES"        nogroup.out    0x00000009
errinfo "second factor failed: ERRINFO_SERVER_DENIED_CONNECTION"                 mfafail.out    0x00000007
errinfo "push not approved in time: ERRINFO_CB_CONNECTION_CANCELLED"             mfatimeout.out 0x00000409
errinfo "unknown reason: ERRINFO_SERVER_DENIED_CONNECTION"                       newreason.out  0x00000007
errinfo "back-end not started: ERRINFO_CB_DESTINATION_NOT_FOUND"                 nobackend.out  0x00000400
errinfo "back-end not started (broker without reason): 0x400"                    oldbackend.out 0x00000400
errinfo "back-end unreachable: ERRINFO_CB_DESTINATION_NOT_FOUND"                 deadport.out   0x00000400
errinfo "RemoteApp request refused: ERRINFO_SERVER_DENIED_CONNECTION"            rail.out       0x00000007
errinfo "smartcard PIN without NLA refused"                                      pin.out        0x00000007
errinfo "TLS login outside AllowTlsFrom: ERRINFO_SERVER_DENIED_CONNECTION"        outsider.out   0x00000007
errinfo "wrong back-end certificate: ERRINFO_CB_DESTINATION_NOT_FOUND"           badcert.out    0x00000400
errinfo "no back-end fingerprint from the broker: ERRINFO_CB_DESTINATION_NOT_FOUND" nocert.out  0x00000400
errinfo "CertificatePolicy=allow: ERRINFO_SERVER_DENIED_CONNECTION"              allowpolicy.out 0x00000007
errinfo "too many progress messages: ERRINFO_CB_DESTINATION_NOT_FOUND"        ws-flood.out   0x00000400
bitmaps() { # description client-output python-expression-over(n, rects, first_ms)
    if python3 - "$2" "$3" <<'PY'
import re, sys
m = re.search(r"bitmap_updates=(\d+) bitmap_rects=(\d+) first_bitmap_ms=(-?\d+)", open(sys.argv[1]).read())
n, rects, first_ms = map(int, m.groups()) if m else (-1, -1, -1)
sys.exit(0 if m and eval(sys.argv[2]) else 1)
PY
    then echo "ok   $1"; else echo "FAIL $1 ($(grep bitmap_updates "$2"))"; fail=1; fi
}
# generic panel, MFA panel, countdown seconds, session start, cleared: at least 6 updates
for bpp in 32 24 16 15; do
    bitmaps "waiting screen at $bpp bpp: panel within 1 s, countdown redrawn, cleared" ws$bpp.out \
        'n >= 6 and 0 < first_ms <= 1000'
done
bitmaps "WaitingScreen=false: no Bitmap Updates before the back-end"         ws-off.out 'n == 0'
bitmaps "broker without progress messages: generic panel, then cleared"      ws-old.out 'n >= 2 and 0 < first_ms <= 1000'
if grep -q "status_info=0x0401" ws32.out && grep -q "status_info=0x0403" ws32.out && ! grep -q status_info ws-off.out; then
    echo "ok   StatusInfo: finding destination, bringing session online (only with StatusInfo=true)"
else
    echo "FAIL StatusInfo PDUs ($(grep status_info ws32.out ws-off.out | tr '\n' ' '))"; fail=1
fi
# the QR code on the decoded screen (32 bpp: planar, 16 bpp: interleaved) reads as the
# login-bound approval URL with the id the broker sent; needs python3 with zxing-cpp and
# Pillow (E2E_QR_PYTHON), else skipped
QRPY=${E2E_QR_PYTHON:-python3}
if "$QRPY" -I -c 'import zxingcpp, PIL' 2>/dev/null; then
    for bpp in 32 16; do
        if [ -s "panel$bpp.ppm" ] && "$QRPY" -I - "panel$bpp.ppm" "$E2E_LOGIN_ID" <<'PY'
import sys, zxingcpp
from PIL import Image
found = [r.text for r in zxingcpp.read_barcodes(Image.open(sys.argv[1]))]
print(found)
sys.exit(0 if found == ["https://rdp1.lab.example.com/web/approve?login=" + sys.argv[2]] else 1)
PY
        then echo "ok   QR code on the $bpp bpp screen decodes to the approval URL with the login's id"
        else echo "FAIL QR code on the $bpp bpp screen"; fail=1; fi
    done
else
    echo "skip QR code decoding: no python3 with zxing-cpp and Pillow (E2E_QR_PYTHON)"
fi
logged() { # description log-file fixed-string
    if grep -qF -- "$3" "$2"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi
}
logged "AllowTlsFrom refusal logged with the socket peer address" proxy-c.log \
    "non-NLA login from 127.0.0.1 refused (AllowTlsFrom="
logged "wrong back-end certificate logged with both fingerprints" proxy-a.log \
    "presented certificate sha256 "
logged "CertificatePolicy other than deny logged" proxy-d.log \
    "CertificatePolicy must be deny"
logged "proxy abandoned the broker request when the client went away" proxy-a.log \
    "front connection closed while waiting for the broker"
logged "... also with the waiting screen" proxy-e.log \
    "front connection closed while waiting for the broker"
logged "malformed QR code from the broker left out, login goes on" proxy-e.log \
    "malformed QR code from the broker left out"
logged "too many progress messages logged" proxy-e.log "more than 32 progress messages"
logged "picker: choice logged" proxy-e.log "desktop picker: gnome (click)"
logged "code field shown with its length" proxy-e.log "code field shown (6 digits)"
logged "code field until Enter shown" proxy-e.log "code field shown (0 digits)"
logged "second code of a login sent" proxy-e.log "code 2 from the waiting screen sent to the broker"
if ! grep -qE "123456|654321" proxy-a.log proxy-e.log proxy-j.log; then
    echo "ok   codes never logged by the proxy"
else
    echo "FAIL a code appears in the proxy log"; fail=1
fi
logged "picker: closed client logged" proxy-e.log "front connection closed during the desktop picker"
logged "picker: channel data cap logged" proxy-e.log "more than 4194304 bytes of channel data during the desktop picker"
# the client really sent the data: without it the pickerchan choice check passes anyway
logged "picker: channel data below the cap sent on the announced channel" pickerchan.out \
    "channel_data=65536 sent=1"
logged "Shutdown Request during the session: Shutdown Request Denied" shutdown.out "shutdown_denied at"
if grep -q "disconnected itself after the denied shutdown request" shutdown.out &&
   ! grep -q "session closed by server" shutdown.out; then
    echo "ok   ... the proxy kept the connection, the client disconnected itself"
else
    echo "FAIL Shutdown Request during the session ($(grep -E 'shutdown|closed|errinfo' shutdown.out | tr '\n' ' '))"; fail=1
fi
# the Ultimatum's reason as the proxy sends it, "provider initiated" (1); FreeRDP before
# 3.33.0 wrote 3 ("user requested") for every reason (FreeRDP #13873)
if grep -q "errinfo=0x00000400" backendend.out && grep -q "server_end: deactivate_all=1 dpu=1" backendend.out; then
    echo "ok   back-end ended the session: code forwarded, Deactivate All and Disconnect Provider Ultimatum to the client"
else
    echo "FAIL back-end ended the session ($(grep -E 'errinfo|server_end' backendend.out | tr '\n' ' '))"; fail=1
fi
if grep -q "shutdown_request sent=1" pickershutdown.out && ! grep -q shutdown_denied pickershutdown.out &&
   ! grep -q "disconnected itself" pickershutdown.out; then
    echo "ok   Shutdown Request during the picker: closed at once, not denied (no session yet)"
else
    echo "FAIL Shutdown Request during the picker ($(grep -E 'shutdown|closed|itself' pickershutdown.out | tr '\n' ' '))"; fail=1
fi
logged "front connection described once per login" proxy-a.log "] front: client \""
logged "... without an auto-reconnect cookie from the e2e client" proxy-a.log "auto-reconnect cookie no, "
observed() { # description key python-expression-over(v)
    if python3 - "$2" "$3" <<'PY'
import re, sys
m = re.search(sys.argv[1] + r"=(\d+)", open("observe.out").read())
v = int(m.group(1)) if m else -1
sys.exit(0 if m and eval(sys.argv[2]) else 1)
PY
    then echo "ok   $1"; else echo "FAIL $1 ($(grep -E 'refresh|suppress|resumed' observe.out | tr '\n' ' '))"; fail=1; fi
}
observed "WaitingScreenObserve: Refresh Rect repaints the whole desktop" refresh_rects 'v >= 192'
observed "WaitingScreenObserve: nothing drawn while the client suppresses output" suppressed_rects 'v == 0'
observed "WaitingScreenObserve: allowing output again repaints the whole desktop" resumed_rects 'v >= 192'
logged "WaitingScreenObserve: Refresh Rect logged" proxy-f.log "client Refresh Rect #1: 1 area(s), first 0,0-"
logged "WaitingScreenObserve: Suppress Output logged" proxy-f.log "client Suppress Output #1: allowDisplayUpdates 0"
logged "WaitingScreenObserve: counts at the end of the wait" proxy-f.log "waiting screen: 1 Refresh Rect, 2 Suppress Output PDU(s) from the client"
logged "unread client data during a wait reported" proxy-g.log "bytes during the wait that were not read"
# TlsKeyLogFile: the secrets of exactly one TLS handshake, the front's (the second field of
# each NSS key log line is the client random); the back-end hop's are not there although
# that login reached proxy B over TLS. Mode 0600 under umask 022.
if grep -q '"user": "keyloguser"' b.log && [ "$(stat -c %a tls-keys.txt 2>/dev/null)" = 600 ] &&
   [ "$(awk '{print $2}' tls-keys.txt | sort -u | wc -l)" = 1 ] &&
   grep -qE '^(CLIENT_RANDOM|CLIENT_TRAFFIC_SECRET_0) ' tls-keys.txt; then
    echo "ok   TlsKeyLogFile: the front's TLS secrets only, mode 0600"
else
    echo "FAIL TlsKeyLogFile ($(stat -c %a tls-keys.txt 2>&1), $(awk '{print $1, substr($2, 1, 8)}' tls-keys.txt 2>/dev/null | tr '\n' ' '))"; fail=1
fi
logged "TlsKeyLogFile: warned per connection" proxy-h.log "TlsKeyLogFile is on: this connection's TLS secrets go to"
logged "TlsKeyLogFile: a relative path is refused and logged" proxy-c.log \
    "TlsKeyLogFile tls-keys-relative.txt not written: not an absolute path"
if [ ! -e tls-keys-relative.txt ]; then echo "ok   TlsKeyLogFile: nothing written for a refused path"
else echo "FAIL TlsKeyLogFile: written to a relative path"; fail=1; fi
if python3 - <<'PY'
import json, sys
f = [json.loads(l) for l in open("f.log")]
b = [json.loads(l) for l in open("b.log")]
pc = [r for r in f if r.get("op") == "pickerchoice" and r["user"] == "pickerobserve"]
ok = (len(pc) == 1 and pc[0].get("asked") and pc[0].get("line") == {"op": "choice", "desktop": "gnome"}
      and any(r["op"] == "login" and r["user"] == "pickerobserve" for r in b))
sys.exit(0 if ok else 1)
PY
then echo "ok   WaitingScreenObserve with the desktop picker: picker shown, key 2 chosen, session reached the back-end"
else echo "FAIL WaitingScreenObserve with the desktop picker ($(grep -h pickerobserve f.log | tr '\n' ' '))"; fail=1; fi
logged "WaitingScreenObserve with the desktop picker: picker drawn" proxy-f.log "desktop picker: 3 desktops"
# WaitingScreenReactivate: the first Demand Active after the connection sequence comes
# before any Bitmap Update (the reactivation at the start of the wait), the panel's
# updates follow it, the second one is the hand-over to the back-end
if python3 - <<'PY'
import re, sys
out = open("reactivate.out").read()
da = [int(b) for b in re.findall(r"demand_active #\d+ at \d+ ms after (\d+) bitmap updates", out)]
sys.exit(0 if len(da) >= 2 and da[0] == 0 and da[1] >= 2 and "deactivate_all #2 " in out else 1)
PY
then echo "ok   WaitingScreenReactivate: Deactivate All + Demand Active before the panel, panel drawn after it"
else echo "FAIL WaitingScreenReactivate ($(grep -E 'deactivate_all #|demand_active|bitmap_updates' reactivate.out | tr '\n' ' '))"; fail=1; fi
if grep -q '"user": "reactivate"' b.log; then echo "ok   WaitingScreenReactivate: the login reached the back-end"
else echo "FAIL WaitingScreenReactivate: the login did not reach the back-end"; fail=1; fi
logged "WaitingScreenReactivate: warned per connection" proxy-i.log "WaitingScreenReactivate is on: "
logged "WaitingScreenReactivate: reactivation completed logged" proxy-i.log "WaitingScreenReactivate: reactivation completed in"
# The rerun after the reactivation's Font List inside PostConnect must not parse the
# consumed PDU again (patches/freerdp/0007 since 3.32.2-8): no tpkt "got 0" warning, no
# transport_check_fds STATE_RUN_FAILED (STATE_RUN_QUIT_SESSION at the end is the logout)
readerr='tpkt_verify_header|got 0|transport_check_fds.*STATE_RUN_FAILED'
if ! grep -qE "$readerr" proxy-i.log; then
    echo "ok   WaitingScreenReactivate: no read error after the reactivation"
else echo "FAIL WaitingScreenReactivate: read error after the reactivation ($(grep -E "$readerr" proxy-i.log | head -3 | tr '\n' ' '))"; fail=1; fi
# Backlog A5 fixes
client_out() { # description client-output python-expression-over(out, t) with t(regex) -> int or -1
    if python3 - "$2" "$3" <<'PY'
import re, sys
out = open(sys.argv[1]).read()
def t(rx):
    m = re.search(rx, out)
    return int(m.group(1)) if m else -1
sys.exit(0 if eval(sys.argv[2]) else 1)
PY
    then echo "ok   $1"; else echo "FAIL $1 ($(grep -E 'gfx|bitmap_updates|demand_active|save_session|redirected|burst' "$2" | tr '\n' ' '))"; fail=1; fi
}
client_out "WaitingScreenGfx: panel over GFX (caps 10.7 confirmed, one surface mapped, planar frames), no Bitmap Updates" gfx.out \
    't(r"caps=0x000A0701 resets=1 surfaces=1 maps=1 frames=(\d+)") >= 6 and t(r"planar=(\d+)") > 0 and t(r"bitmap_updates=(\d+)") == 0 and 0 < t(r"first_frame_ms=(-?\d+)") <= 1000'
client_out "WaitingScreenGfx: surface deleted and Graphics channel closed before the hand-over's reactivation" gfx.out \
    't(r"deleted=(\d+)") >= 1 and 0 < t(r"gfx closed at (\d+) ms") <= t(r"demand_active #1 at (\d+) ms after 0 bitmap")'
logged "WaitingScreenGfx: every frame acknowledged, the client's Close came" proxy-j.log "acknowledged; Graphics channel closed"
if python3 - <<'PY'
import re, sys
m = re.search(r"waiting screen over GFX: (\d+) frames, (\d+) acknowledged; Graphics channel closed", open("proxy-j.log").read())
sys.exit(0 if m and m.group(1) == m.group(2) and int(m.group(1)) >= 6 else 1)
PY
then echo "ok   ... all frames acknowledged"; else echo "FAIL WaitingScreenGfx frame acknowledgements"; fail=1; fi
if grep -q '"user": "reactivate"' j.log && [ "$(grep -c '"user": "reactivate"' b.log)" -ge 4 ]; then
    echo "ok   WaitingScreenGfx: the logins reached the back-end"
else echo "FAIL WaitingScreenGfx: back-end not reached"; fail=1; fi
# the decoded GFX screen: the card (white) and the screen colour, i.e. the panel was drawn
if python3 - "panelgfx.ppm" <<'PY'
import sys
d = open(sys.argv[1], "rb").read()
p = d.split(None, 4)[4]
px = [p[i:i + 3] for i in range(0, len(p), 3 * 7)]
white, screen = px.count(b"\xff\xff\xff"), px.count(b"\x1e\x1f\x24")
sys.exit(0 if white > 5000 and screen > len(px) // 2 else 1)
PY
then echo "ok   WaitingScreenGfx: the decoded screen shows the panel"; else echo "FAIL WaitingScreenGfx: no panel on the decoded screen"; fail=1; fi
if "$QRPY" -I -c 'import zxingcpp, PIL' 2>/dev/null; then
    if "$QRPY" -I - "panelgfx.ppm" "$E2E_LOGIN_ID" <<'PY'
import sys, zxingcpp
from PIL import Image
found = [r.text for r in zxingcpp.read_barcodes(Image.open(sys.argv[1]))]
sys.exit(0 if found == ["https://rdp1.lab.example.com/web/approve?login=" + sys.argv[2]] else 1)
PY
    then echo "ok   QR code on the GFX screen decodes to the approval URL"
    else echo "FAIL QR code on the GFX screen"; fail=1; fi
else
    echo "skip QR code on the GFX screen: no python3 with zxing-cpp and Pillow (E2E_QR_PYTHON)"
fi
client_out "LogonNotify: one Save Session Info (plain notify) after the hand-over" gfx.out \
    'out.count("save_session_info type=2 ") == 1 and out.count("save_session_info") == 1 and t(r"save_session_info type=2 at (\d+) ms") >= t(r"demand_active #1 at (\d+) ms")'
logged "LogonNotify: logged" proxy-j.log "logon notification to the client (Save Session Info, plain notify)"
client_out "all three off (proxy K): a GFX client gets Bitmap Updates, no GFX frames, no logon notification" gfx-off.out \
    't(r"bitmap_updates=(\d+)") >= 6 and t(r"frames=(\d+)") == 0 and "gfx open" not in out and "save_session_info" not in out'
client_out "WaitingScreenReactivate with a GFX client: reactivation first, then the panel over GFX" reactivate-gfx.out \
    '0 < t(r"demand_active #1 at (\d+) ms after 0 bitmap") <= t(r"gfx open at (\d+) ms") and t(r"frames=(\d+)") >= 1 and t(r"bitmap_updates=(\d+)") == 0'
logged "fallback: a client without GFX gets Bitmap Updates, logged" proxy-e.log \
    "waiting screen as Bitmap Updates, not over GFX: the client did not announce the Graphics Pipeline"
jl() { # description python-expression-over(j, b): j.log logins, b.log logins
    if python3 - "$2" <<'PY'
import json, sys
load = lambda f: [r for r in map(json.loads, open(f)) if r["op"] == "login"]
j, b = load("j.log"), load("b.log")
n = lambda log, user: sum(1 for r in log if r["user"] == user)
sys.exit(0 if eval(sys.argv[1]) else 1)
PY
    then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi
}
client_out "input before the first Font List: not redirected, the login goes on" burst.out \
    '"burst before Font List #1 sent=1" in out and "redirected #" not in out'
jl "... one broker login, back-end reached" 'n(j, "burst") == 1 and n(b, "burst") == 1'
logged "... FreeRDP dropped the input (before activation)" proxy-j.log "Input event before activation, ignoring"
if python3 - <<'PY'
import json, sys
j = [json.loads(l) for l in open("j.log")]
pc = [r for r in j if r.get("op") == "pickerchoice" and r["user"] == "pickergfx"]
cc = [r for r in j if r.get("op") == "codeentry" and r["user"] == "codegfx"]
sys.exit(0 if pc and pc[0].get("line") == {"op": "choice", "desktop": "gnome"} and cc and cc[0]["accepted"] else 1)
PY
then echo "ok   WaitingScreenGfx: the desktop picker and the code field read their keys over GFX"
else echo "FAIL WaitingScreenGfx: picker or code field ($(grep -h 'gfx\"' j.log | tr '\n' ' '))"; fail=1; fi
client_out "... their panels over GFX, no Bitmap Updates" pickergfx.out 't(r"frames=(\d+)") >= 3 and t(r"bitmap_updates=(\d+)") == 0'
client_out "... (code field)" codegfx.out 't(r"frames=(\d+)") >= 6 and t(r"bitmap_updates=(\d+)") == 0'
logged "Remote Credential Guard required: client got a negotiation response, not a dropped connection" \
    rcg.out "remote credential guard requested but not supported"
if grep -q -- "--> CONNECTION_STATE_CAPABILITIES_EXCHANGE_DEMAND_ACTIVE" proxy-a.log &&
   ! grep -q -- "--> CONNECTION_STATE_MULTITRANSPORT_BOOTSTRAPPING_RESPONSE" proxy-a.log; then
    echo "ok   no multitransport offered (no UDP listener): no Initiate Multitransport Request"
else
    echo "FAIL multitransport offered although the proxy has no UDP listener"; fail=1
fi
# [Server] HandshakeTimeout: FreeRDP 3.34 and later (proxies L, M, fake broker l.log)
hsv=$("$PROXY" --version 2>/dev/null | sed -n 's/.* version \([0-9]*\)\.\([0-9]*\).*/\1 \2/p' | head -1)
read -r hsmaj hsmin <<< "${hsv:-0 0}"
if [ "$hsmaj" -gt 3 ] || { [ "$hsmaj" -eq 3 ] && [ "$hsmin" -ge 34 ]; }; then
    # the shorter wait is proxy L's (closed by the proxy), the longer one proxy M's
    if python3 - <<'PY'
import json, sys
p = sorted((r for r in map(json.loads, open("l.log")) if r["op"] == "pushwait"), key=lambda r: r["waited"])
sys.exit(0 if len(p) == 2 and p[0]["closed"] and p[0]["waited"] < 5 and not p[1]["closed"] and p[1]["waited"] >= 7.5 else 1)
PY
    then echo "ok   HandshakeTimeout: 2.5 s ends an 8 s MFA wait, 12 s lets it finish"
    else echo "FAIL HandshakeTimeout ($(grep -h pushwait l.log | tr '\n' ' '))"; fail=1; fi
    logged "... the proxy aborted the slow login" proxy-l.log "did not finish the connection sequence in time"
    logged "... the module names the setting" proxy-l.log "proxy.ini [Server] HandshakeTimeout is 2500 ms"
else
    echo "skip HandshakeTimeout: freerdp-proxy older than 3.34 (${hsv:-unknown version})"
fi
if [ $fail -ne 0 ]; then
    echo "--- proxy A log:"; grep -E "fastrdp|ERROR" proxy-a.log | tail -20
    echo "--- proxy E log:"; grep -E "fastrdp|ERROR" proxy-e.log | tail -20
    echo "--- proxy I log:"; grep -E "fastrdp|ERROR" proxy-i.log | tail -20
    echo "--- proxy J log:"; grep -E "fastrdp|ERROR" proxy-j.log | tail -30
fi
exit $fail
