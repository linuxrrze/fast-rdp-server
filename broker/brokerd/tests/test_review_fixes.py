# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Marcel Ritter <marcel@linux-ng.de>
"""Robustness fixes from the code review of 2026-12: logins that wait (push) or look
things up (NSS, PAM) never keep others from running; session records of GNOME and Plasma
are reaped; bad client values, failing commands and odd privacyIDEA answers get a reply
and one log line; the privacyIDEA client against a real HTTP server; subprocesses of
cancelled calls are killed; one hung file server does not stop the looks into other
homes; typed configuration values."""

import asyncio
import http.server
import json
import logging
import os
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

from fastrdp_broker import config, home, identity, keycloak_otp, mfa, pamauth, sysutil, tgtnotify, tickets
from fastrdp_broker.backends import BackendError, LoginRequest
from fastrdp_broker.backends.gnome import GnomeBackend
from fastrdp_broker.backends.plasma import PlasmaBackend
from fastrdp_broker.backends.xrdp import XrdpBackend
from fastrdp_broker.config import ConfigError, KeycloakOtpSection, MfaSection, PrivacyIdeaSection
from fastrdp_broker.privacyidea import MAX_BODY, MAX_POLL_ERRORS, PrivacyIdea, PrivacyIdeaError
from fastrdp_broker.state import Session, StateStore
from fastrdp_broker.tokens import TokenStore
from test_gaps import _BrokerHarness, raw_example, user
from test_server import make_cfg, request


# ------------------------------------------------------------------ privacyIDEA
class FakePrivacyIdea(http.server.ThreadingHTTPServer):
    """privacyIDEA's /auth, /validate/triggerchallenge, /validate/polltransaction and
    /validate/check. `script[path]`: answers (status, body) given one after the other,
    the last one again and again; a body that is not a dict is sent as it is."""

    def __init__(self):
        super().__init__(("127.0.0.1", 0), self.Handler)
        self.url = f"http://127.0.0.1:{self.server_address[1]}"
        self.script: dict[str, list] = {}
        self.requests: list[tuple[str, dict, str | None]] = []

    @staticmethod
    def ok(value=True, **extra):
        return 200, {"result": {"status": True, "value": value}, **extra}

    @staticmethod
    def error(status, message="ERR"):
        return status, {"result": {"status": False, "error": {"message": message}}}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def answer(self, form):
            srv = self.server
            path = self.path.split("?")[0]
            srv.requests.append((path, form, self.headers.get("Authorization")))
            answers = srv.script[path]
            status, body = answers.pop(0) if len(answers) > 1 else answers[0]
            if callable(body):
                status, body = body(form, self.headers.get("Authorization"))
            raw = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            self.answer(dict(urllib.parse.parse_qsl(
                self.rfile.read(int(self.headers["Content-Length"])).decode(), keep_blank_values=True)))

        def do_GET(self):
            self.answer(dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query)))


class PrivacyIdeaHttpTests(unittest.TestCase):
    """The real client (urllib) against a local HTTP server."""

    def setUp(self):
        self.srv = FakePrivacyIdea()
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.pwfile = Path(self.tmp.name, "pi.pw")
        self.pwfile.write_text("s3cret\n")
        self.cfg = PrivacyIdeaSection(url=self.srv.url, realm="lab", timeout=5, push_timeout=5,
                                      poll_interval=0.01, service_user="svc",
                                      service_password_file=str(self.pwfile))
        self.pi = PrivacyIdea(self.cfg)

    def paths(self):
        return [p for p, _, _ in self.srv.requests]

    def test_trigger_challenge_with_the_service_account(self):
        self.srv.script = {"/auth": [FakePrivacyIdea.ok({"token": "jwt1"})],
                           "/validate/triggerchallenge": [FakePrivacyIdea.ok(1, detail={"transaction_id": "tx1"})]}
        self.assertEqual(self.pi.trigger_challenge("alice", None), "tx1")
        self.assertEqual(self.pi.trigger_challenge("alice", None), "tx1")     # the token is reused
        self.assertEqual(self.paths(), ["/auth", "/validate/triggerchallenge", "/validate/triggerchallenge"])
        self.assertEqual(self.srv.requests[0][1], {"username": "svc", "password": "s3cret"})
        self.assertEqual(self.srv.requests[1][1:], ({"user": "alice", "realm": "lab"}, "jwt1"))

    def test_refused_token_is_dropped_and_asked_for_again_once(self):
        def trigger(form, auth):
            if auth != "fresh":
                return FakePrivacyIdea.error(401, "Authentication failure")
            return FakePrivacyIdea.ok(1, detail={"transaction_id": "tx2"})

        self.srv.script = {"/auth": [FakePrivacyIdea.ok({"token": "fresh"})],
                           "/validate/triggerchallenge": [(200, trigger)]}
        self.pi._jwt, self.pi._jwt_time = "stale", time.monotonic()
        with self.assertLogs("fastrdp_broker.privacyidea", "INFO") as logs:
            self.assertEqual(self.pi.trigger_challenge("alice", None), "tx2")
        self.assertIn("signing in again", logs.output[0])
        self.assertEqual(self.paths(), ["/validate/triggerchallenge", "/auth", "/validate/triggerchallenge"])
        self.assertEqual(self.pi._jwt, "fresh")
        # a token privacyIDEA keeps refusing: one new sign-in, then the error
        self.srv.script["/validate/triggerchallenge"] = [FakePrivacyIdea.error(401, "Authentication failure")]
        self.srv.requests.clear()
        with self.assertRaisesRegex(PrivacyIdeaError, "Authentication failure") as ctx:
            self.pi.trigger_challenge("alice", None)
        self.assertEqual(ctx.exception.status, 401)
        self.assertEqual(self.paths(), ["/validate/triggerchallenge", "/auth", "/validate/triggerchallenge"])
        # other errors are not retried
        self.srv.script["/validate/triggerchallenge"] = [FakePrivacyIdea.error(400, "user unknown")]
        self.srv.requests.clear()
        with self.assertRaisesRegex(PrivacyIdeaError, "user unknown"):
            self.pi.trigger_challenge("alice", None)
        self.assertEqual(self.paths(), ["/validate/triggerchallenge"])

    def test_odd_answers_are_privacyidea_errors(self):
        check = "/validate/check"
        for body, msg in (([1, 2], "not a JSON object"), (b"<html>", "check"), ({"result": None}, "without a result"),
                          ({"result": {"status": False, "error": "text"}}, "unknown error"),
                          (b" " * (MAX_BODY + 10), "longer than")):
            self.srv.script = {check: [(200, body)]}
            with self.subTest(body=str(body)[:20]), self.assertRaisesRegex(PrivacyIdeaError, msg):
                self.pi.check_otp("alice", "123456")
        self.srv.script = {check: [(502, b"Bad Gateway")]}
        with self.assertRaisesRegex(PrivacyIdeaError, "HTTP 502") as ctx:
            self.pi.check_otp("alice", "123456")
        self.assertEqual(ctx.exception.status, 502)
        # /auth without a token, "detail": null, an unreadable password file
        self.srv.script = {"/auth": [FakePrivacyIdea.ok(True)]}
        with self.assertRaisesRegex(PrivacyIdeaError, "without a token"):
            self.pi.trigger_challenge("alice", None)
        self.srv.script = {"/auth": [FakePrivacyIdea.ok({"token": "jwt"})],
                           "/validate/triggerchallenge": [FakePrivacyIdea.ok(0, detail=None)]}
        self.assertIsNone(self.pi.trigger_challenge("alice", None))
        self.pi._jwt = None
        self.cfg.service_password_file = os.path.join(self.tmp.name, "gone")
        with self.assertRaisesRegex(PrivacyIdeaError, "service password file .*gone: No such file"):
            self.pi.trigger_challenge("alice", None)

    def test_push_survives_failed_polls(self):
        poll, check = "/validate/polltransaction", "/validate/check"
        self.srv.script = {poll: [(502, b"x"), FakePrivacyIdea.ok(False), (502, b"x"), (502, b"x"),
                                  FakePrivacyIdea.ok(True)],
                           check: [FakePrivacyIdea.ok(True)]}
        with self.assertLogs("fastrdp_broker.privacyidea", "WARNING") as logs:
            self.assertTrue(self.pi.wait_for_push("alice", "tx1"))
        self.assertEqual(len(logs.output), 3)
        self.assertEqual(self.srv.requests[-1][1], {"user": "alice", "realm": "lab", "pass": "",
                                                    "transaction_id": "tx1"})
        # more than MAX_POLL_ERRORS in a row: the error
        self.srv.script = {poll: [(502, b"x")]}
        self.srv.requests.clear()
        with self.assertLogs("fastrdp_broker.privacyidea", "WARNING"), \
                self.assertRaisesRegex(PrivacyIdeaError, "HTTP 502"):
            self.pi.wait_for_push("alice", "tx1")
        self.assertEqual(len(self.srv.requests), MAX_POLL_ERRORS + 1)

    def test_poll_push(self):
        poll, check = "/validate/polltransaction", "/validate/check"
        self.srv.script = {poll: [FakePrivacyIdea.ok(False), FakePrivacyIdea.ok(True)],
                           check: [FakePrivacyIdea.ok(False)]}
        self.assertIsNone(self.pi.poll_push("alice", "tx1"))      # not answered yet
        self.assertIs(self.pi.poll_push("alice", "tx1"), False)   # answered, the final check refused it


# ------------------------------------------------------------------ push wait, thread pools
class PushWaitTests(unittest.IsolatedAsyncioTestCase):
    def factor(self, **pi):
        sf = mfa.SecondFactor(MfaSection(mode="push", privacyidea=PrivacyIdeaSection(
            url="https://pi", **{"push_timeout": 5, "poll_interval": 0.01, **pi})))
        sf.pi = mock.Mock()
        sf.pi.trigger_challenge.return_value = "tx"
        return sf

    async def test_polls_until_answered(self):
        sf = self.factor()
        sf.pi.poll_push.side_effect = [None, None, True]
        self.assertEqual(await sf.verify("alice", None, "pw"), "push")
        self.assertEqual(sf.pi.poll_push.call_count, 3)
        sf.pi.poll_push.side_effect = [None, False]              # the final check refused it
        with self.assertRaises(mfa.MfaDenied) as ctx:
            await sf.verify("alice", None, "pw")
        self.assertEqual(ctx.exception.reason, "mfa_timeout")

    async def test_push_timeout(self):
        sf = self.factor(push_timeout=0.1)
        sf.pi.poll_push.return_value = None
        started = time.monotonic()
        with self.assertRaises(mfa.MfaDenied) as ctx:
            await sf.verify("alice", None, "pw")
        self.assertEqual(ctx.exception.reason, "mfa_timeout")
        self.assertLess(time.monotonic() - started, 2)

    async def test_failed_polls_are_tolerated(self):
        sf = self.factor()
        down = PrivacyIdeaError("/validate/polltransaction: HTTP 502", 502)
        sf.pi.poll_push.side_effect = [down] * MAX_POLL_ERRORS + [None, down, True]
        with self.assertLogs("fastrdp_broker.mfa", "WARNING") as logs:
            self.assertEqual(await sf.verify("alice", None, "pw"), "push")
        self.assertEqual(len(logs.output), MAX_POLL_ERRORS + 1)
        sf.pi.poll_push.side_effect = [down] * (MAX_POLL_ERRORS + 1)
        with self.assertLogs("fastrdp_broker.mfa", "WARNING"), self.assertRaises(mfa.MfaDenied) as ctx:
            await sf.verify("alice", None, "pw")
        self.assertEqual((str(ctx.exception), ctx.exception.reason), ("MFA service unavailable", "mfa_failed"))

    async def test_waiting_pushes_hold_no_thread(self):
        # more waiting logins than the default executor has threads: other work still runs
        sf = self.factor(push_timeout=30, poll_interval=30)
        sf.pi.poll_push.return_value = None
        waiting = [asyncio.create_task(sf.verify(f"user{i}", None, "pw")) for i in range(48)]
        try:
            for _ in range(200):
                if sf.pi.poll_push.call_count == len(waiting):
                    break
                await asyncio.sleep(0.02)
            self.assertEqual(sf.pi.poll_push.call_count, len(waiting))
            self.assertEqual(await asyncio.wait_for(asyncio.to_thread(lambda: "ran"), 5), "ran")
        finally:
            for t in waiting:
                t.cancel()
            await asyncio.gather(*waiting, return_exceptions=True)


class PamPoolTests(unittest.IsolatedAsyncioTestCase):
    async def test_own_threads(self):
        self.assertTrue((await pamauth.run(lambda: threading.current_thread().name)).startswith("fastrdp-pam"))
        self.assertEqual(pamauth._pending, 0)
        with self.assertRaises(pamauth.PamError):                 # errors pass through
            await pamauth.run(mock.Mock(side_effect=pamauth.PamError("authenticate", 7, "no")))
        self.assertEqual(pamauth._pending, 0)

    async def test_bounded(self):
        release = threading.Event()
        with mock.patch.object(pamauth, "MAX_PENDING", 2):
            hung = [asyncio.create_task(pamauth.run(release.wait, 10)) for _ in range(2)]
            await asyncio.sleep(0.05)
            with self.assertRaises(pamauth.PamError) as ctx:
                await pamauth.run(lambda: None)
            self.assertEqual(ctx.exception.step, "busy")
            # an abandoned check counts until its thread returns
            hung[0].cancel()
            await asyncio.sleep(0.05)
            self.assertEqual(pamauth._pending, 2)
            release.set()
            await asyncio.gather(*hung, return_exceptions=True)
            for _ in range(100):
                if pamauth._pending == 0:
                    break
                await asyncio.sleep(0.01)
            self.assertEqual(pamauth._pending, 0)
            await pamauth.run(lambda: None)


class OffLoopTests(_BrokerHarness, unittest.IsolatedAsyncioTestCase):
    """NSS lookups and PAM checks of every operation run in their pools, not in the loop."""

    async def test_threads(self):
        seen = []

        def recorded(name, fn):
            def wrapper(*args):
                seen.append((name, threading.current_thread().name))
                return fn(*args)
            return wrapper

        identity.resolve.side_effect = recorded("nss", identity.resolve.side_effect)
        identity.resolve_login.side_effect = recorded("nss", identity.resolve_login.side_effect)
        self.pam.authenticate.side_effect = recorded("pam", lambda *a: None)
        self.pam.account_ok.side_effect = recorded("pam", lambda *a: None)
        sock = self.cfg.broker.socket
        self.assertTrue((await self.login())["ok"])
        self.assertTrue((await request(sock, {"op": "web_token", "user": "alice"}))["ok"])
        self.assertTrue((await request(sock, {"op": "mfa_pending", "user": "alice"}))["ok"])
        reply = await request(sock, {"op": "mfa_decide", "user": "alice", "id": "x", "approve": False,
                                     "auth_time": 1})
        self.assertEqual(reply["reason"], "approval_unknown")
        with mock.patch("fastrdp_broker.identity.resolve_principal",
                        side_effect=recorded("nss", lambda n, r, a: self.users[n])), \
                mock.patch("fastrdp_broker.identity.names_other_account",
                           side_effect=recorded("nss", lambda *a: False)):
            self.assertTrue((await self.nla(password="pw"))["ok"])
        self.assertEqual(len(seen), 9, seen)
        for kind, thread in seen:
            self.assertTrue(thread.startswith(f"fastrdp-{kind}"), seen)


# ------------------------------------------------------------------ session records
class ReapTests(_BrokerHarness, unittest.IsolatedAsyncioTestCase):
    def record(self, backend, desktop=None, who="alice", port=33901):
        s = Session(user=who, backend=backend, desktop=desktop or backend, port=port)
        self.broker.state.put(s)
        return s

    async def test_gnome_and_plasma_sessions_that_ended_are_dropped(self):
        self.record("gnome")
        self.record("plasma", port=33902)
        active = {"gnome-headless-session@alice.service"}
        with mock.patch.object(sysutil, "unit_active", side_effect=lambda unit: unit in active) as asked, \
                self.assertLogs("fastrdp.broker", "INFO") as logs:
            await self.broker.reap()
        self.assertEqual({c.args[0] for c in asked.call_args_list},
                         {"gnome-headless-session@alice.service", "fastrdp-plasma@alice.service"})
        self.assertIsNotNone(self.broker.state.get("alice", "gnome"))
        self.assertIsNone(self.broker.state.get("alice", "plasma"))
        self.assertIn("alice: plasma session gone, dropping its record", logs.output[-1])
        self.assertEqual(self.broker.state.ports_in_use(), {33901})   # the port is free again

    async def test_a_starting_session_and_an_unknown_state_keep_the_record(self):
        self.record("gnome")
        with mock.patch.object(sysutil, "unit_active", return_value=False) as asked:
            async with self.broker.user_locks["alice"]:              # a login is starting it
                await self.broker.reap()
            asked.assert_not_called()
        with mock.patch.object(sysutil, "unit_active", side_effect=sysutil.CommandError("timeout: systemctl")), \
                self.assertLogs("fastrdp.broker", "WARNING") as logs:
            await self.broker.reap()
        self.assertIn("gnome session state unknown, record kept: timeout: systemctl", logs.output[-1])
        self.assertIsNotNone(self.broker.state.get("alice", "gnome"))

    async def test_periodic(self):
        self.record("gnome")
        with mock.patch("fastrdp_broker.server.REAP_INTERVAL", 0.05), \
                mock.patch.object(sysutil, "unit_active", return_value=False):
            task = asyncio.create_task(self.broker.reap_forever())
            for _ in range(100):
                if self.broker.state.get("alice", "gnome") is None:
                    break
                await asyncio.sleep(0.02)
            task.cancel()
        self.assertIsNone(self.broker.state.get("alice", "gnome"))

    async def test_picker_does_not_take_an_ended_gnome_session_for_running(self):
        self.record("gnome")
        with mock.patch.object(sysutil, "unit_active", return_value=False), \
                mock.patch.object(sysutil, "user_sessions", return_value=[]):
            self.assertEqual(await self.broker.running_desktops(self.users["alice"]), {})
        with mock.patch.object(sysutil, "unit_active", return_value=True), \
                mock.patch.object(sysutil, "user_sessions", return_value=[]):
            self.assertEqual(await self.broker.running_desktops(self.users["alice"]), {"gnome": "gnome"})

    async def test_sessions_of_a_proxy_that_is_gone(self):
        self.assertTrue((await self.login(session_id="s1"))["ok"])
        self.assertEqual(self.broker.active_pids, {"s1": os.getpid()})  # the test is the "proxy"
        gone = subprocess.Popen(["true"])
        gone.wait()
        self.broker.active["s2"], self.broker.active_pids["s2"] = "carol", gone.pid
        with self.assertLogs("fastrdp.broker", "INFO") as logs:
            self.broker.prune_active()
        self.assertIn("1 session(s) of a proxy process that is gone", logs.output[-1])
        self.assertEqual((self.broker.active, self.broker.active_pids), ({"s1": "alice"}, {"s1": os.getpid()}))
        await request(self.cfg.broker.socket, {"op": "end", "session_id": "s1"})
        self.assertEqual((self.broker.active, self.broker.active_pids), ({}, {}))


class BackendAliveTests(unittest.IsolatedAsyncioTestCase):
    async def test_alive_and_reusable(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = make_cfg(tmp)
            state = StateStore(cfg.broker.state_dir)
            alice = user()
            for cls, unit in ((GnomeBackend, "gnome-headless-session@alice.service"),
                              (PlasmaBackend, "fastrdp-plasma@alice.service")):
                b = cls(cfg, state, TokenStore(60))
                s = Session(user="alice", backend=b.name, desktop=b.name, port=33950)
                with self.subTest(b.name), mock.patch.object(sysutil, "unit_active", return_value=True) as asked, \
                        mock.patch("fastrdp_broker.netcheck.listener_uids", return_value=set()):
                    self.assertTrue(await b.alive(s))                 # its RDP server is gone: still alive
                    asked.assert_awaited_with(unit)
                    self.assertFalse(await b.reusable(alice, s))      # ... but not usable as it is
                    self.assertFalse(await b.reusable(alice, None))
                with mock.patch.object(sysutil, "unit_active", return_value=True), \
                        mock.patch("fastrdp_broker.netcheck.listener_uids", return_value={alice.uid}):
                    self.assertTrue(await b.reusable(alice, s))
                with mock.patch.object(sysutil, "unit_active", return_value=False):
                    self.assertFalse(await b.alive(s))


class KlistLimitTests(unittest.IsolatedAsyncioTestCase):
    async def test_at_most_klist_parallel_at_a_time(self):
        running = peak = 0

        async def query(u):
            nonlocal running, peak
            running += 1
            peak = max(peak, running)
            await asyncio.sleep(0.01)
            running -= 1
            return {"state": "none"}

        users = [user(f"u{i}", uid=2000 + i) for i in range(40)]
        with mock.patch.object(tickets, "query", query):
            out = await tickets.query_all(users)
        self.assertEqual((len(out), peak), (40, tickets.KLIST_PARALLEL))


# ------------------------------------------------------------------ requests and errors
class RequestTests(_BrokerHarness, unittest.IsolatedAsyncioTestCase):
    async def test_client_values_are_refused_before_the_first_factor(self):
        pi = self.set_mfa("push")
        for kw, said in (({"desktop_hint": "x" * 1025}, "invalid field 'desktop_hint'; accepted: at most 1024"),
                         ({"height": 100}, "invalid field 'height' (100); accepted: 200..8192"),
                         ({"width": 0, "height": 0}, "invalid field 'width' (0)"),
                         ({"user": ""}, "missing field 'user'"),
                         ({"password": "p" * 1025}, "invalid field 'password'; accepted: at most 1024"),
                         ({"width": "wide"}, "invalid field 'width'; accepted")):
            with self.subTest(kw=str(kw)[:30]), self.assertLogs("fastrdp.broker", "WARNING") as logs:
                self.assertEqual(await self.login(client_address="192.0.2.7", **kw), self.refused("denied"))
                self.assertIn("login request from '192.0.2.7' refused: " + said, logs.output[-1])
        self.assertNotIn("ppp", "".join(logs.output))
        self.pam.authenticate.assert_not_called()
        pi.trigger_challenge.assert_not_called()
        # what the module itself sets stays a protocol error (no reply)
        self.assertEqual(await self.login(session_id="x" * 65), {})
        # absent or null sizes: the default geometry, as before
        self.set_mfa("none")
        self.assertTrue((await self.login(width=None, height=None))["ok"])

    async def test_failing_commands_and_files_get_a_reply(self):
        for exc, said in ((sysutil.CommandError("timeout: loginctl list-sessions"), "timeout: loginctl"),
                          (OSError(28, "No space left on device"), "No space left on device"),
                          (TimeoutError(), "TimeoutError")):
            self.ensure.side_effect = exc
            with self.subTest(said), self.assertLogs("fastrdp.broker", "ERROR") as logs:
                self.assertEqual(await self.login(), {"ok": False, "error": "session could not be started",
                                                     "reason": "backend"})
                self.assertIn("login failed: ", logs.output[-1])
                self.assertIn(said, logs.output[-1])
                self.assertNotIn("Traceback", "".join(logs.output))
        self.ensure.side_effect = None
        with mock.patch.object(self.broker, "reap", side_effect=OSError(5, "Input/output error")), \
                mock.patch("fastrdp_broker.server.peer_uid", return_value=0), \
                self.assertLogs("fastrdp.broker", "ERROR"):
            self.assertEqual(await request(self.cfg.broker.socket, {"op": "status"}),
                             {"ok": False, "error": "operation failed", "reason": "backend"})

    async def test_odd_privacyidea_answer_is_an_mfa_failure(self):
        pi = self.set_mfa("push")
        pi.trigger_challenge.side_effect = PrivacyIdeaError("/validate/triggerchallenge: answer is not a JSON object")
        with self.assertLogs("fastrdp_broker.mfa", "ERROR") as logs:
            self.assertEqual(await self.login(), self.refused("mfa_failed"))
        self.assertIn("privacyIDEA error for alice", logs.output[-1])


class BackendErrorTests(unittest.IsolatedAsyncioTestCase):
    async def test_xrdp_loginctl_failure_is_a_backend_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = make_cfg(tmp)
            state = StateStore(cfg.broker.state_dir)
            b = XrdpBackend(cfg, state, TokenStore(60))
            state.put(Session(user="alice", backend="xrdp", desktop="xfce"))
            req = LoginRequest(user(), cfg.desktops["xfce"], "pw", 1280, 720)
            for exc in (sysutil.CommandError("timeout: loginctl list-sessions"), FileNotFoundError(2, "No such file")):
                with self.subTest(exc=exc), mock.patch("fastrdp_broker.netcheck.listener_uids", return_value={0}), \
                        mock.patch.object(sysutil, "run", side_effect=exc):
                    with self.assertRaisesRegex(BackendError, "xrdp session for alice: "):
                        await b.ensure(req)
                    with self.assertRaisesRegex(BackendError, "xrdp logout of alice: "):
                        await b.logout(user())
            self.assertIsNotNone(state.get("alice", "xrdp"))

    async def test_home_that_cannot_be_looked_at(self):
        with mock.patch.object(home, "inspect", side_effect=OSError(112, "Host is down")), \
                self.assertRaisesRegex(home.HomeError, "home directory /nonexistent of alice cannot be "
                                                       "checked: Host is down"):
            await home.prepare(user(), "check", home.HomePool(), 1.0)


# ------------------------------------------------------------------ code_or_web
class CodeReservationTests(unittest.IsolatedAsyncioTestCase):
    def factor(self, **kw):
        cfg = MfaSection(mode="code_or_web", web_approval_timeout=5, code_attempts=3, code_user_failures=2,
                         keycloak=KeycloakOtpSection(issuer="https://kc.example.org/realms/lab", client_id="c",
                                                     client_secret_file="/nonexistent"), **kw)
        sf = mfa.SecondFactor(cfg)
        sf.kc = mock.Mock()
        return sf

    def test_codes_being_checked_count(self):
        f = mfa.CodeFailures(MfaSection(code_user_failures=2))
        f.record("alice")
        self.assertFalse(f.blocked("alice"))
        f.reserve("alice")
        self.assertTrue(f.blocked("alice"))
        self.assertFalse(f.blocked("bob"))
        f.release("alice")
        self.assertFalse(f.blocked("alice"))
        f.release("alice")                                       # never below zero
        self.assertEqual(f.checking, {})

    async def test_parallel_logins_get_no_extra_guesses(self):
        sf = self.factor()
        release = threading.Event()

        def check(user_name, code):
            release.wait(5)
            return keycloak_otp.WRONG

        sf.kc.check.side_effect = check
        logins = []
        for _ in range(4):
            codes = mfa.CodeEntry()
            logins.append((codes, asyncio.create_task(sf.code_or_web("alice", "alice", "tls", None, codes))))
        await asyncio.sleep(0.05)
        with self.assertLogs("fastrdp_broker.mfa", "WARNING") as logs:
            for codes, _ in logins:
                self.assertTrue(codes.put("111111"))
            await asyncio.sleep(0.2)
            self.assertEqual(sf.kc.check.call_count, 2)          # code_user_failures, not four
            self.assertEqual(sf.code_failures.checking, {"alice": 2})
            release.set()
            for _ in range(100):
                if not sf.code_failures.checking:
                    break
                await asyncio.sleep(0.02)
        self.assertTrue(any("code entry closed" in line for line in logs.output), logs.output)
        self.assertEqual(len(sf.code_failures.failures["alice"]), 2)
        self.assertTrue(all(not codes.open for codes, _ in logins))
        for _, task in logins:
            task.cancel()
        await asyncio.gather(*(t for _, t in logins), return_exceptions=True)
        self.assertEqual(sf.approvals.pending, {})

    async def test_wrong_code_of_an_abandoned_login_counts(self):
        sf = self.factor()
        started, release = threading.Event(), threading.Event()

        def check(user_name, code):
            started.set()
            release.wait(5)
            return keycloak_otp.WRONG

        sf.kc.check.side_effect = check
        codes = mfa.CodeEntry()
        login = asyncio.create_task(sf.code_or_web("alice", "alice", "tls", None, codes))
        await asyncio.sleep(0.05)
        codes.put("111111")
        self.assertTrue(await asyncio.to_thread(started.wait, 5))
        login.cancel()                                           # the proxy dropped the login
        with self.assertRaises(asyncio.CancelledError):
            await login
        self.assertEqual(sf.code_failures.checking, {"alice": 1})
        release.set()
        for _ in range(100):
            if not sf.code_failures.checking:
                break
            await asyncio.sleep(0.02)
        self.assertEqual((sf.code_failures.checking, len(sf.code_failures.failures["alice"])), ({}, 1))

    async def test_unreachable_keycloak_of_an_abandoned_login_is_quiet(self):
        sf = self.factor()
        started, release = threading.Event(), threading.Event()

        def check(user_name, code):
            started.set()
            release.wait(5)
            raise keycloak_otp.KeycloakError("down")

        sf.kc.check.side_effect = check
        codes = mfa.CodeEntry()
        login = asyncio.create_task(sf.code_or_web("alice", "alice", "tls", None, codes))
        await asyncio.sleep(0.05)
        codes.put("111111")
        self.assertTrue(await asyncio.to_thread(started.wait, 5))
        login.cancel()
        await asyncio.gather(login, return_exceptions=True)
        handler = mock.Mock()
        asyncio.get_running_loop().set_exception_handler(handler)
        release.set()
        for _ in range(100):
            if not sf.code_failures.checking:
                break
            await asyncio.sleep(0.02)
        import gc
        gc.collect()
        await asyncio.sleep(0)
        handler.assert_not_called()                              # no "exception was never retrieved"
        self.assertEqual((sf.code_failures.checking, sf.code_failures.failures), ({}, {}))


# ------------------------------------------------------------------ subprocesses
class SubprocessCancelTests(unittest.IsolatedAsyncioTestCase):
    async def cancelled(self, start):
        procs = []
        real = asyncio.create_subprocess_exec

        async def spawn(*argv, **kw):
            procs.append(await real(*argv, **kw))
            return procs[-1]

        with mock.patch("asyncio.create_subprocess_exec", spawn):
            task = asyncio.create_task(start())
            for _ in range(100):
                if procs:
                    break
                await asyncio.sleep(0.02)
            await asyncio.sleep(0.05)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        (proc,) = procs
        self.assertEqual(proc.returncode, -9)                    # killed and reaped

    async def test_run(self):
        await self.cancelled(lambda: sysutil.run("sleep", "60"))

    async def test_run_dropped(self):
        me = user(uid=os.getuid())
        me = identity.LocalUser(me.name, os.getuid(), os.getgid(), me.home, me.groups)
        real = asyncio.create_subprocess_exec

        async def spawn(*argv, user=None, group=None, extra_groups=None, **kw):  # not root here
            return await real(*argv, **kw)

        with mock.patch("asyncio.create_subprocess_exec", spawn):
            await self.cancelled(lambda: sysutil.run_dropped(me, "sleep", "60"))

    async def test_a_time_limit_of_the_caller_kills_it_too(self):
        procs = []
        real = asyncio.create_subprocess_exec

        async def spawn(*argv, **kw):
            procs.append(await real(*argv, **kw))
            return procs[-1]

        with mock.patch("asyncio.create_subprocess_exec", spawn), self.assertRaises(TimeoutError):
            await asyncio.wait_for(sysutil.run("sleep", "60"), 0.2)   # as Broker.running_desktops
        self.assertEqual(procs[0].returncode, -9)


# ------------------------------------------------------------------ home pool
class HomePoolTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        info = Path(self.tmp.name, "mountinfo")
        info.write_text("".join(f"{i} 1 0:{i} / {mp} rw - {fs} src rw\n" for i, (mp, fs) in enumerate(
            (("/", "ext4"), ("/home", "ext4"), ("/nfs/a", "nfs4"), ("/nfs/b", "nfs4")), 20)))
        self.pool = home.HomePool(str(info))
        self.release = threading.Event()
        self.addCleanup(self.release.set)

    def test_mount_point(self):
        for path, mount in (("/nfs/a/alice", "/nfs/a"), ("/nfs/a", "/nfs/a"), ("/nfs/ab/x", "/"),
                            ("/home/bob/.config", "/home"), ("/srv/x", "/"), ("relative", "/"), ("", "/")):
            self.assertEqual(self.pool.mount_point(path), mount, path)

    async def test_results_and_errors(self):
        self.assertEqual(await self.pool.run("/home/a", 1, lambda x: x * 2, 21), 42)
        with self.assertRaises(PermissionError):
            await self.pool.run("/home/a", 1, mock.Mock(side_effect=PermissionError(13, "denied")))
        self.assertEqual(self.pool.stuck, {})

    async def test_a_hung_server_does_not_stop_the_others(self):
        hang = mock.Mock(side_effect=lambda: self.release.wait(10))
        for i in range(home.HomePool.PER_MOUNT):
            with self.assertRaises(TimeoutError):
                await self.pool.run(f"/nfs/a/user{i}", 0.05, hang)
        self.assertEqual(self.pool.stuck, {"/nfs/a": home.HomePool.PER_MOUNT})
        # further looks below the hung mount: refused at once, no more threads
        started = time.monotonic()
        with self.assertLogs("fastrdp.home", "WARNING") as logs:
            for i in range(20):
                with self.assertRaises(TimeoutError):
                    await self.pool.run(f"/nfs/a/more{i}", 5, hang)
        self.assertLess(time.monotonic() - started, 1)
        self.assertEqual(hang.call_count, home.HomePool.PER_MOUNT)
        self.assertEqual(len(logs.output), 1)                     # said once
        self.assertIn("2 look(s) into home directories below /nfs/a have not returned", logs.output[0])
        # other mounts are not affected, however many logins there are
        results = await asyncio.gather(*(self.pool.run(f"/nfs/b/user{i}", 2, lambda i=i: i) for i in range(50)))
        self.assertEqual(results, list(range(50)))
        self.assertEqual(await self.pool.run("/home/bob", 2, lambda: "ok"), "ok")
        # the server answers again
        with self.assertLogs("fastrdp.home", "INFO") as logs:
            self.release.set()
            for _ in range(100):
                if not self.pool.stuck:
                    break
                await asyncio.sleep(0.02)
        self.assertIn("home directories below /nfs/a answer again", logs.output[-1])
        self.assertEqual(await self.pool.run("/nfs/a/alice", 2, lambda: "back"), "back")

    async def test_broker_reads_the_desktop_preference_through_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            from fastrdp_broker.server import Broker

            broker = Broker(make_cfg(tmp))
            self.assertIsInstance(broker.home_pool, home.HomePool)
            alice = user(home="/nfs/a/alice")
            broker.home_pool = self.pool
            with mock.patch.object(identity, "read_desktop_pref", side_effect=lambda u: self.release.wait(10)), \
                    self.assertLogs("fastrdp.broker", "WARNING"):
                broker.cfg.broker.home_read_timeout = 0.05
                for _ in range(3):
                    self.assertIsNone(await broker.read_desktop_pref(alice))
            self.assertEqual(self.pool.stuck, {"/nfs/a": 2})


# ------------------------------------------------------------------ configuration
class TypedConfigTests(unittest.TestCase):
    def check(self, section, key, value, said):
        raw = raw_example()
        target = raw
        for part in section.split("."):
            target = target.setdefault(part, {})
        target[key] = value
        with self.subTest(section=section, key=key, value=value), self.assertRaisesRegex(ConfigError, said):
            config.parse(raw)

    def test_lists_of_strings(self):
        for section, key in (("auth", "realms"), ("auth", "allow_groups"), ("mfa", "exempt_groups"),
                             ("web", "allowed_clients"), ("desktops.xfce", "groups")):
            for value in ("127.0.0.1", ["a", 1], [""], None if False else 5):
                self.check(section, key, value, rf"\[{section}\] {key} must be a list of strings")

    def test_numbers_strings_and_switches(self):
        for section, key, value, said in (
                ("mfa", "otp_lengths", [0], "otp_lengths must be a list of whole numbers in 4..16"),
                ("mfa", "otp_lengths", ["6"], "otp_lengths must be"),
                ("mfa", "otp_lengths", 6, "otp_lengths must be"),
                ("mfa", "otp_lengths", [-6], "otp_lengths must be"),
                ("mfa", "yubikey_otp", "yes", "yubikey_otp must be true or false"),
                ("mfa.privacyidea", "poll_interval", 0, "poll_interval must be a number in 0.2..60"),
                ("mfa.privacyidea", "poll_interval", "1.5", "poll_interval must be"),
                ("mfa.privacyidea", "timeout", 0, "timeout must be a number in 1..120"),
                ("mfa.privacyidea", "push_timeout", "60", "push_timeout must be a number in 5..600"),
                ("mfa.privacyidea", "push_timeout", True, "push_timeout must be"),
                ("mfa.privacyidea", "verify_tls", "false", "verify_tls must be true or false"),
                ("mfa.privacyidea", "url", ["https://pi"], "url must be a string"),
                ("broker", "token_ttl", "60", "token_ttl must be a whole number in 5..3600"),
                ("broker", "token_ttl", 0, "token_ttl must be"),
                ("broker", "session_start_timeout", 1.5, "session_start_timeout must be a whole number in 5..600"),
                ("broker", "port_range", [33900, "34899"], "port_range must be"),
                ("broker", "port_range", [33900], "port_range must be"),
                ("broker", "port_range", "33900-34899", "port_range must be"),
                ("broker", "state_dir", 7, "state_dir must be a string"),
                ("web", "token_ttl", 1.5, "token_ttl must be a whole number"),
                ("web", "enabled", "true", "enabled must be true or false"),
                ("auth", "allow_tls_password_login", 1, "allow_tls_password_login must be true or false"),
                ("auth", "pam_service", ["fastrdp"], "pam_service must be a string"),
                ("desktops.xfce", "label", 5, "label must be a string"),
        ):
            self.check(section, key, value, said)

    def test_desktop_names(self):
        for name in ("xfce.new", "my desktop", "x" * 65, "../x"):
            raw = raw_example()
            raw["desktops"][name] = {"backend": "xrdp", "xsession": "xfce"}
            with self.subTest(name=name), self.assertRaisesRegex(ConfigError, "desktop names are"):
                config.parse(raw)
        raw = raw_example()
        raw["desktops"]["Plasma_6-x11"] = {"backend": "xrdp", "xsession": "plasmax11"}
        self.assertIn("Plasma_6-x11", config.parse(raw).desktops)

    def test_the_examples_and_usual_values_still_parse(self):
        cfg = config.parse(raw_example())
        self.assertEqual((cfg.mfa.otp_lengths, cfg.broker.port_range), ([6], (33900, 34899)))
        raw = raw_example()
        raw["mfa"].update(otp_lengths=[6, 8], exempt_groups=[])
        raw["mfa"].setdefault("privacyidea", {}).update(timeout=2.5, push_timeout=120, poll_interval=0.5)
        raw["broker"].update(port_range=[40000, 40100], token_ttl=30, session_start_timeout=180)
        raw["auth"].update(realms=["EXAMPLE.COM", "ad.example.com"], allow_groups=["rdp-users"])
        cfg = config.parse(raw)
        self.assertEqual((cfg.broker.port_range, cfg.auth.realms), ((40000, 40100), ["EXAMPLE.COM", "AD.EXAMPLE.COM"]))


class StartupWarningTests(unittest.TestCase):
    def test_several_realms_with_short_names(self):
        from fastrdp_broker.server import Broker

        with tempfile.TemporaryDirectory() as tmp:
            cfg = make_cfg(tmp)
            cfg.auth.realms, cfg.auth.strip_realm = ["A.EXAMPLE.COM", "B.EXAMPLE.COM"], True
            with self.assertLogs("fastrdp.broker", "WARNING") as logs:
                Broker(cfg)
            self.assertTrue(any("[auth] realms has 2 realms (A.EXAMPLE.COM, B.EXAMPLE.COM) and strip_realm = true"
                                in line for line in logs.output), logs.output)
            for realms, strip in ((["A.EXAMPLE.COM"], True), (["A.EXAMPLE.COM", "B.EXAMPLE.COM"], False)):
                cfg.auth.realms, cfg.auth.strip_realm = realms, strip
                with self.assertLogs("fastrdp.broker", "WARNING") as logs:
                    logging.getLogger("fastrdp.broker").warning("marker")
                    Broker(cfg)
                self.assertFalse(any("strip_realm" in line for line in logs.output), logs.output)

    def test_unreadable_session_records_are_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "sessions.json").write_text('[{"user": "alice"')
            with self.assertLogs("fastrdp.state", "ERROR") as logs:
                state = StateStore(tmp)
            self.assertEqual(state.sessions, {})
            self.assertIn("sessions.json is unreadable", logs.output[0])
            self.assertIn("starting without session records", logs.output[0])


# ------------------------------------------------------------------ one rule, one place
class SharedRulesTests(unittest.TestCase):
    def test_renewable(self):
        t = tickets.Ticket("krbtgt/R@R", 0, 1000, renew_until=5000, flags="FRIA")
        self.assertTrue(tickets.tgt_renewable(t))
        for odd in (tickets.Ticket("krbtgt/R@R", 0, 1000, renew_until=None, flags="FRIA"),
                    tickets.Ticket("krbtgt/R@R", 0, 1000, renew_until=1000, flags="FRIA"),
                    tickets.Ticket("krbtgt/R@R", 0, 1000, renew_until=5000, flags="FIA"),
                    tickets.Ticket("krbtgt/R@R", 0, 1000)):
            self.assertFalse(tickets.tgt_renewable(odd), odd)
        self.assertTrue(tickets.tgt_renewable(tickets.Ticket("krbtgt/R@R", 0, 1000, renew_until=5000)))
        # fastrdpctl tickets and the session's reminder say the same
        cache = tickets.Cache("KCM:1500", "alice@R", [tickets.Ticket("krbtgt/R@R", 0, 1000, None, "FRIA")])
        self.assertFalse(tickets.describe(cache, now=10)["renewable"])
        out = ("Ticket cache: KCM:1500\nDefault principal: alice@R\n\n"
               "Valid starting     Expires            Service principal\n"
               "01/01/70 00:00:00  01/01/70 00:16:40  krbtgt/R@R\n\tFlags: FRIA\n")
        self.assertFalse(tgtnotify.tgt_status(out).renewable)

    def test_cache_type(self):
        from fastrdp_broker import tgt

        self.assertIs(tgt.cache_type, tickets.cache_type)
        self.assertEqual([tickets.cache_type(n) for n in ("KCM:1500:1", "/tmp/krb5cc_1", "dir:/x", "x")],
                         ["KCM", "FILE", "DIR", "FILE"])


if __name__ == "__main__":
    unittest.main()
