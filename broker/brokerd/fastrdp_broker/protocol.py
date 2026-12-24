# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Marcel Ritter <marcel@linux-ng.de>
"""Wire protocol: one JSON object per line over a Unix stream socket.

Proxy module -> broker.sock:
  {"op": "login", "session_id": str, "method": "nla"|"tls", "user": str, "domain": str,
   "password": str|null, "principal": str|null, "smartcard": bool, "remote_guard": bool,
   "desktop_hint": str|null, "client_address": str|null, "width": int|null,
   "height": int|null, "connection_type": int, "kdc_evidence": [str] (NLA only),
   "progress": 1 (optional), "keyboard_layout": int (with "progress"),
   "picker": 1 (optional, with "progress"), "code_entry": 1 (optional, with "progress")}
  -> 0..n progress messages (only if the request has "progress": 1), then
  -> {"ok": true, "user": str, "desktop": str,
      "target": {"host": str, "port": int, "username": str, "password": str,
                 "domain": str, "security": "tls"|"nla", "cert_sha256": str}}
  -> {"ok": false, "error": str, "reason": str}

  {"op": "end", "session_id": str}  -> {"ok": true}

  "smartcard": NLA with TSSmartCardCreds; "password" then holds the PIN and is ignored.
  "remote_guard": NLA with TSRemoteGuardCreds (Remote Credential Guard, mstsc /remoteGuard;
  proxy.ini [FastRDP] AcceptRemoteGuard). The module discarded the forwarded Kerberos
  tickets; "password" is null. Identity only: the principal is the identity, there is no
  session TGT. Both flags are false for TLS logins and are absent from older modules.
  "kdc_evidence": what the KDC asserted in the Kerberos service ticket, verified with the
  service key by the proxy's FreeRDP (patches/freerdp/0005): "ind:<authentication
  indicator>" (MIT/FreeIPA CAMMAC) and "sid:S-1-..." (enabled group SIDs from the PAC:
  ExtraSids, domain and resource groups), at most 512 items. Kerberos NLA logins only; []
  if the ticket carried none; absent for TLS logins, from older modules and when FreeRDP
  cannot tell. Compared with [mfa] kdc_evidence_as_mfa (Broker.kdc_evidence).

  "progress": 1: the module shows a waiting screen (proxy.ini [FastRDP] WaitingScreen,
  fastrdp_plugin.c waitingScreen) and takes progress messages before the reply: one JSON
  object per line with a "progress" field; the reply is the first line without one.
  Requests without "progress" (older modules, WaitingScreen off) get the reply alone; a
  module that asks gets none from an older broker and keeps its generic panel. The module
  accepts at most 32 progress messages, each within the 64 KiB line limit.
    {"progress": "mfa", "method": "push"|"web"|"push_or_web"|"code_or_web"|"lab_keypress", "timeout_s": int,
     "lines": [str], "countdown": str, "approve_url": str, "qr": [str],
     "code_entry": {"digits": int, "label": str, "checking": str, "message": str}}
      once the login waits for the user's second factor (mfa.SecondFactor notify): a
      privacyIDEA push, the approval page, or both; again with method "web" when only the
      approval page is left (push_or_web, push failed or timed out). Never for exempt
      groups, nla_kdc_enforced, kdc_evidence_as_mfa, reconnect grace or an appended OTP.
      "timeout_s": seconds the wait may take (countdown, labelled "countdown");
      "approve_url" and "qr" ([ui] approve_url, qr_code) only for web and push_or_web:
      "approve_url" is the page as configured (the text shows it for typing), "qr" the QR
      code of the login-bound URL <approve_url>?login=<id> (ui.login_url(), "id" as in
      mfa_pending below) as rows of "0"/"1" (qrcode.py, dark = "1", without the quiet
      zone), at most version 10 (57 rows).
      "code_entry" ([mfa] code_or_web, only if the request has "code_entry": 1: the
      module draws the field and reads the client's input, as for the picker): the module
      shows a field for the authenticator code below the lines, "label" in front of the
      masked digits and "message" (the previous code was wrong, or could not be checked;
      "" at first) below it. It reads digits until "digits" are typed (4..10; 0: until
      Enter, at most 10) and sends
        {"op": "code", "code": "<4..10 ASCII digits>"}
      then shows "checking" until the broker's next message: a prompt with a new field
      (wrong code: "message" says so and how many attempts are left), one without
      "code_entry" (too many wrong codes of the user: the approval page only), or what
      follows a success (session start, picker, reply). The broker accepts codes only
      while a field is open; one that comes after the approval page answered is dropped.
      The code is never logged by either side. Each "mfa" message restarts the countdown
      with the time left.
      "lab_keypress" (LAB ONLY, [mfa] lab_keypress_users, mfa.SecondFactor.lab_keypress):
      instead of the second factor, the same field until Enter ("digits" 0) under a LAB
      text; any code the module sends lets the login go on, unchecked. Only for a request
      with "code_entry": 1; otherwise the configured second factor applies.
    {"progress": "choose_desktop", "options": [{"name": str, "label": str, "running": bool}],
     "default": str, "timeout_s": int, "lines": [str], "countdown": str, "hint": str}
      the desktop picker ([broker] desktop_picker, Broker.pick_desktop): after the second
      factor, only if the request has "picker": 1 (the module can draw the rows and read
      the client's input: WaitingScreen, patches/freerdp/0007), names no desktop
      ("desktop_hint"), is no web login, the user may use more than one desktop and, with
      "if_multiple", has not chosen one before (desktop_choice() source). 2..9
      options in [desktops] order ("label" with the running/reconnects/blocked marks of
      [ui] picker_running, picker_reconnects, picker_blocked; "running": the desktop of a
      running session), "default" preselected (one of them; a blocked desktop, which
      cannot start now, only if no other can), "timeout_s" 3..60. The module answers once:
        {"op": "choice", "desktop": str|null}
      null (Esc, or the countdown ran out) = "default". The broker waits timeout_s + 5
      seconds; no answer, a name it did not offer, or one the user may no longer use gives
      "default" (logged). An answer after that is logged and ignored.
    {"progress": "session_start", "lines": [str]}
      before the back-end session is started or reused (GNOME/Plasma can take a while).
  "lines": texts from [ui] (ui.py) in [ui] language or the language of "keyboard_layout"
  (the client's keyboard layout, [MS-RDPBCGR] 2.2.1.3.2) with [ui] language_from_keyboard.
  Progress messages are queued without waiting for the module; failing to send one never
  fails or delays the login. ("mfa_pending" below is the webgate's, unrelated.)

  The module closes the connection without waiting for the "login" reply when its RDP
  client goes away (e.g. mstsc closed during an MFA push or the desktop picker). The
  broker then cancels the login (Broker.login_unless_abandoned): a push or web approval
  wait stops, a session start already under way completes, nothing is recorded as
  connected. While a login is pending the module sends nothing but the one "choice" line
  after a "choose_desktop" prompt and "code" lines (at most 32) after prompts with
  "code_entry"; any other data (also a "choice" before the prompt, a second one, one from
  a module without "picker": 1, a "code" from a module without "code_entry": 1, or a
  malformed code) is a protocol error and closes the connection without a reply.

fastrdp-webgate ([web] gateway_user) -> broker.sock:
  {"op": "web_token", "user": str}
  -> {"ok": true, "user": str, "token": "fastrdp-web1:...", "desktops": [str]}
  {"op": "web_desktops", "user": str}
  -> {"ok": true, "user": str, "default": str, "rdp_desktop": str|null,
      "desktops": [{"name": str, "label": str}]}
  {"op": "web_set_desktop", "user": str, "desktop": str|null}
  -> {"ok": true, "user": str, "rdp_desktop": str|null}
  Refusals as for "login".

  "default": the desktop an RDP login without a client hint gets now; "rdp_desktop":
  the desktop the user chose for RDP logins on the chooser page (desktopprefs.py; null:
  none, or no longer allowed). web_set_desktop stores it (null removes it); a desktop the
  user may not use is refused ("not_allowed"), a failed write gives "unavailable". The
  "desktop" field must be present.

  [mfa] mode web / push_or_web / code_or_web (mfa.WebApprovals): logins waiting for their user's
  approval on the webgate's approval page. "user" is the name the webgate signed in
  (resolved like a TLS login); only that account's logins are listed or decided.
  {"op": "mfa_pending", "user": str, "auth_time": int (optional)}
  -> {"ok": true, "user": str, "pending": [{"id": str, "method": "nla"|"tls",
      "client_address": str|null, "age_s": int, "single_pending_conflict": bool,
      "code": str, "needs_fresh_sign_in": bool}]}
  "auth_time" (mfa_pending): the webgate's sign-in; "needs_fresh_sign_in" is true for a
  login that this sign-in cannot approve ("approval_stale" below), so the page offers a
  new sign-in instead of an Approve button bound to fail. Without "auth_time": false.
  {"op": "mfa_decide", "user": str, "id": str, "approve": bool, "auth_time": int,
   "bound": bool (optional, absent: false)}
  -> {"ok": true, "approved": bool}
  -> {"ok": false, "error": "not decided", "reason": "approval_unknown"|"approval_finished"|
      "approval_conflict"|"approval_stale", "outcome": str (approval_finished only)}
  "auth_time": the ID token's auth_time (Unix time) of the sign-in that decides. Approve
  is refused for a sign-in more than [mfa] web_approval_max_auth_age seconds older than
  the login ("approval_stale") and, with web_approval_single_pending, while the user has
  more than one pending login ("approval_conflict"; every entry says so) unless "bound":
  the user opened the approval page with this login's id (<approve_url>?login=<id>, the
  QR code of its own waiting screen), so it is this login that the user approves; the
  others stay pending. "bound" relaxes nothing else (auth_time, user, finished). The id
  (random, 128 bits) is no credential: the webgate still signs the user in with MFA.
  Deny is always accepted. "approval_unknown": no such pending login of this user (another user's id
  looks the same); "approval_finished": it was already approved, denied, expired or
  abandoned ("outcome": approved|denied|expired|abandoned, kept for 5 minutes). A missing
  or malformed field is a protocol error.
  "code": two random digits per pending login, shown on the waiting screen ([ui] {code}),
  on the approval page and in notifications, so the user can tell which login is which.

  {"op": "mfa_events", "wait_s": int (0..25, absent: 0)}
  -> {"ok": true, "events": [
       {"event": "pending", "id": str, "user": str, "method": "nla"|"tls",
        "client_address": str|null, "created": int, "timeout_s": int, "code": str} |
       {"event": "finished", "id": str, "user": str,
        "outcome": "approved"|"denied"|"expired"|"abandoned"}]}
  Long poll of fastrdp-webgate's notifier (approval notifications, docs/notifications.md):
  the events since the last poll, oldest first, at most 100; with none queued it waits up
  to "wait_s" seconds for the first and may return []. "user" is the local account,
  "created" Unix time. A "pending" event whose login has ended by the time it is
  collected is left out (its "finished" event still comes). Events are queued only while
  a notifier polls (from its first poll until 5 minutes after its last), at most 256;
  more are dropped and counted ("status" "mfa_events"). Logins never wait for this. One
  consumer is expected: two would split the events between them. "user" in the request
  is ignored.

Refusals: "error" stays generic ("access denied", "session could not be started",
"not permitted"); details go to the broker log only. "reason" is machine-readable; the
proxy module maps it to an RDP Set Error Info code ([MS-RDPBCGR] 2.2.5.1.1):
  "denied"       bad or unknown credentials (never told apart), invalid web token, realm,
                 policy (session_tgt = required), anything else              -> 0x7
  "not_allowed"  identity proven, but not in allow_groups, account check failed
                 (expired, locked, pam_access) or no permitted desktop        -> 0x9
  "mfa_failed"   second factor rejected (also Deny on the approval page),
                 missing or MFA service unavailable                          -> 0x7
  "mfa_timeout"  push or web approval not given in time                      -> 0x409
  "backend"      session could not be started (also a command or file the
                 broker needs failed: one error line in its log)             -> 0x400
What the RDP client sets is checked before the first factor (Broker.check_login_request):
an empty user name, "user", "password" or "desktop_hint" over 1024 characters, "width"
outside 320..8192 or "height" outside 200..8192 (null: [defaults] geometry) are refused
with "denied" and a log line. Fields only the module sets ("session_id",
"keyboard_layout", "kdc_evidence", ...) stay protocol errors: no reply.
"not_allowed" confirms the credentials, so a TLS password login that still owes its
second factor gets "denied" instead (Broker.authz_reason). Receivers treat unknown
reasons like "denied".

PAM module -> token.sock (root only):
  {"op": "redeem", "user": str, "token": str} -> {"ok": true, "password": str|null}

Admin (root) -> broker.sock:
  {"op": "status"} -> {"ok": true, "sessions": [...], "mfa_grace_entries": int,
                       "mfa_pending_approvals": int, "mfa_events": {"consumer": bool,
                       "queued": int, "sent": int, "dropped": int, "last_poll": int|null},
                       ..., "tickets": {account: {...}}}
      "mfa_events": the approval notification queue (mfa_events above); "last_poll"
      Unix time of the notifier's last poll (null: none since the broker started).
  {"op": "tickets", "user": str|absent} -> {"ok": true, "tickets": {account: {...}}}
      TGT metadata of each session user's (or one account's) default credential cache:
      state ok|expiring|not_renewable_soon|expired|none|unknown, principal, cache,
      cache_type, expires (UTC ISO), expires_in (s), renewable, renew_until, renew_in,
      caches (number in the collection), error (tickets.py)
  {"op": "logout", "user": str} -> {"ok": true}
  {"op": "clear_grace", "user": str|absent} -> {"ok": true, "cleared": int}
      forget [mfa] reconnect_grace entries of one local account (absent: all)
  {"op": "desktop_pref", "user": str, "set": str|absent, "clear": bool|absent}
  -> {"ok": true, "user": str, "rdp_desktop": str|null, "rdp_desktop_allowed": bool,
      "home_desktop": str|null, "desktop": str|null, "source": str, "group": str|null,
      "allowed": [str], "login_allowed": bool}
  -> {"ok": false, "error": str, "reason": "not_allowed", "user": str, "allowed": [str]}
      fastrdpctl desktop: the desktop stored for the account's RDP logins (the one
      web_set_desktop stores; "user" resolved like a TLS login). "set" stores a desktop
      the account may use (else "not_allowed", with the desktops it may use), "clear":
      true removes it (both at once: protocol error); a failed write gives
      "unavailable". The reply then shows the state afterwards: "rdp_desktop" the stored
      desktop (also one no longer allowed: "rdp_desktop_allowed" false, ignored),
      "home_desktop" ~/.config/fastrdp/desktop (null: none, unreadable or
      home_read_timeout), "desktop" what an RDP login without a client hint gets now
      (null: no permitted desktop) and "source" why: web_pref (the stored desktop),
      home_file, group_default ("group" names the group, [defaults.groups]) or default
      ([defaults] desktop); "none" if no desktop is permitted. "login_allowed": the
      account is in [auth] allow_groups (or no groups are configured).
"""

from __future__ import annotations

import asyncio
import json
import socket
import struct

MAX_LINE = 64 * 1024


class ProtocolError(Exception):
    pass


def peer_uid(writer: asyncio.StreamWriter) -> int:
    sock: socket.socket = writer.get_extra_info("socket")
    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", creds)
    return uid


def peer_pid(writer: asyncio.StreamWriter) -> int | None:
    """The peer's process id (SO_PEERCRED), None if it cannot be told."""
    try:
        sock: socket.socket = writer.get_extra_info("socket")
        creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid, _uid, _gid = struct.unpack("3i", creds)
    except Exception:  # noqa: BLE001 - only used to forget sessions of a proxy that is gone
        return None
    return pid if pid > 0 else None


async def read_message(reader: asyncio.StreamReader) -> dict | None:
    try:
        line = await reader.readuntil(b"\n")
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise ProtocolError("truncated message") from None
    except asyncio.LimitOverrunError:
        raise ProtocolError("message too large") from None
    try:
        msg = json.loads(line)
    except json.JSONDecodeError as exc:
        raise ProtocolError(f"invalid JSON: {exc}") from None
    if not isinstance(msg, dict) or not isinstance(msg.get("op"), str):
        raise ProtocolError("message must be an object with an 'op' field")
    return msg


async def write_message(writer: asyncio.StreamWriter, msg: dict) -> None:
    writer.write(json.dumps(msg, separators=(",", ":")).encode() + b"\n")
    await writer.drain()


def str_field(msg: dict, key: str, *, required: bool = False, max_len: int = 1024) -> str | None:
    value = msg.get(key)
    if value is None or value == "":
        if required:
            raise ProtocolError(f"missing field {key!r}")
        return None
    if not isinstance(value, str) or len(value) > max_len:
        raise ProtocolError(f"invalid field {key!r}")
    return value


def int_field(msg: dict, key: str, lo: int, hi: int) -> int | None:
    value = msg.get(key)
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or not lo <= value <= hi:
        raise ProtocolError(f"invalid field {key!r}")
    return value
