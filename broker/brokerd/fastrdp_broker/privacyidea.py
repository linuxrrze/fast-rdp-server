# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Marcel Ritter <marcel@linux-ng.de>
"""Small privacyIDEA REST client (blocking; call via asyncio.to_thread)."""

from __future__ import annotations

import json
import logging
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .config import PrivacyIdeaSection

log = logging.getLogger(__name__)


MAX_BODY = 1024 * 1024
# A push wait survives this many failed polls in a row (a timeout, a 502 while
# privacyIDEA restarts); one more ends it.
MAX_POLL_ERRORS = 3


class PrivacyIdeaError(Exception):
    """`status`: the HTTP status of privacyIDEA's answer, None if there was none."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def _read_json(resp) -> dict:
    """The JSON object of an answer of at most MAX_BODY bytes. Raises ValueError."""
    raw = resp.read(MAX_BODY + 1)
    if len(raw) > MAX_BODY:
        raise ValueError(f"answer longer than {MAX_BODY} bytes")
    body = json.loads(raw)
    if not isinstance(body, dict):
        raise ValueError("answer is not a JSON object")
    return body


class PrivacyIdea:
    def __init__(self, cfg: PrivacyIdeaSection):
        self.cfg = cfg
        self.base = cfg.url.rstrip("/")
        if not cfg.verify_tls:
            self.ssl = ssl._create_unverified_context()  # lab only, warned at startup
        else:
            self.ssl = ssl.create_default_context(cafile=cfg.ca_file or None)
        self._jwt: str | None = None
        self._jwt_time = 0.0

    def _request(self, method: str, path: str, params: dict, auth: str | None = None) -> dict:
        data = None
        url = self.base + path
        if method == "GET":
            url += "?" + urllib.parse.urlencode(params)
        else:
            data = urllib.parse.urlencode(params).encode()
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Accept", "application/json")
        if auth:
            req.add_header("Authorization", auth)
        status = None
        try:
            with urllib.request.urlopen(req, timeout=self.cfg.timeout, context=self.ssl) as resp:
                body = _read_json(resp)
        except urllib.error.HTTPError as exc:
            status = exc.code
            try:
                with exc:
                    body = _read_json(exc)
            except (ValueError, OSError):
                raise PrivacyIdeaError(f"{path}: HTTP {exc.code}", exc.code) from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise PrivacyIdeaError(f"{path}: {exc}") from None
        result = body.get("result")
        if not isinstance(result, dict):
            raise PrivacyIdeaError(f"{path}: answer without a result", status)
        if not result.get("status", False):
            error = result.get("error")
            err = error.get("message", "unknown error") if isinstance(error, dict) else "unknown error"
            raise PrivacyIdeaError(f"{path}: {err}", status)
        return body

    def _user_params(self, user: str) -> dict:
        params = {"user": user}
        if self.cfg.realm:
            params["realm"] = self.cfg.realm
        return params

    def check(self, user: str, passw: str, transaction_id: str | None = None) -> dict:
        params = self._user_params(user) | {"pass": passw}
        if transaction_id:
            params["transaction_id"] = transaction_id
        return self._request("POST", "/validate/check", params)

    def check_otp(self, user: str, otp: str) -> bool:
        return bool(self.check(user, otp)["result"].get("value"))

    def _service_auth(self) -> str:
        # privacyIDEA JWTs are valid for 1h by default; refresh well before.
        if self._jwt and time.monotonic() - self._jwt_time < 1800:
            return self._jwt
        try:
            with open(self.cfg.service_password_file, encoding="utf-8") as fh:
                password = fh.read().strip()
        except OSError as exc:
            raise PrivacyIdeaError(f"service password file {self.cfg.service_password_file}: "
                                   f"{exc.strerror or exc}") from None
        body = self._request(
            "POST", "/auth", {"username": self.cfg.service_user, "password": password}
        )
        value = body["result"].get("value")
        token = value.get("token") if isinstance(value, dict) else None
        if not isinstance(token, str) or not token:
            raise PrivacyIdeaError("/auth: answer without a token")
        self._jwt = token
        self._jwt_time = time.monotonic()
        return token

    def trigger_challenge(self, user: str, password: str | None) -> str | None:
        """Start a challenge (e.g. push). Returns the transaction id or None."""
        if self.cfg.service_user:
            try:
                body = self._request(
                    "POST", "/validate/triggerchallenge", self._user_params(user), self._service_auth()
                )
            except PrivacyIdeaError as exc:
                if exc.status != 401:
                    raise
                # The cached token is no longer accepted (privacyIDEA restarted with a new
                # key, a shorter token lifetime): get a new one, once.
                log.info("privacyIDEA refused the service account's token (%s); signing in again", exc)
                self._jwt = None
                body = self._request(
                    "POST", "/validate/triggerchallenge", self._user_params(user), self._service_auth()
                )
        elif password:
            # Requires privacyIDEA policy otppin=userstore: the user password triggers challenges.
            body = self.check(user, password)
        else:
            raise PrivacyIdeaError("cannot trigger challenge: no service account and no password")
        detail = body.get("detail")
        txid = detail.get("transaction_id") if isinstance(detail, dict) else None
        return txid if isinstance(txid, str) and txid else None

    def poll_push(self, user: str, transaction_id: str) -> bool | None:
        """One look at a push: None while it is not answered, else whether the final
        check accepted it. Short (one or two requests of at most `timeout` seconds), so
        that the wait itself needs no thread (mfa.SecondFactor.push)."""
        body = self._request("GET", "/validate/polltransaction", {"transaction_id": transaction_id})
        if not body["result"].get("value"):
            return None
        # Finalize: an empty pass together with the transaction id completes the push.
        final = self.check(user, "", transaction_id)
        return bool(final["result"].get("value"))

    def wait_for_push(self, user: str, transaction_id: str,
                      cancel: threading.Event | None = None) -> bool:
        """Polls until the push is approved (True) or push_timeout passes (False).
        Setting `cancel` (the login was abandoned) stops the polling early (False).
        Blocking for the whole wait: the broker uses poll_push() from its event loop
        instead. Up to MAX_POLL_ERRORS failed polls in a row are tolerated."""
        stop = cancel or threading.Event()
        deadline = time.monotonic() + self.cfg.push_timeout
        errors = 0
        while time.monotonic() < deadline and not stop.is_set():
            try:
                state = self.poll_push(user, transaction_id)
                errors = 0
            except PrivacyIdeaError as exc:
                errors += 1
                if errors > MAX_POLL_ERRORS:
                    raise
                log.warning("push of %s: poll failed (%s); trying again", user, exc)
                state = None
            if state is not None:
                return state
            if stop.wait(self.cfg.poll_interval):
                break
        return False
