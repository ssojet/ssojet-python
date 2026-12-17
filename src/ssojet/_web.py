"""Cookie and request-checking logic shared by the framework helpers."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, Optional
from urllib.parse import urlsplit

from .config import SSOJetConfig
from .session import chunk_value, join_chunks
from .transaction import TRANSACTION_TTL

SESSION_COOKIE = "__ssojet_session"
TX_COOKIE = "__ssojet_tx"
"""Same names as the JavaScript adapters, so the cookies are interchangeable."""
MAX_CHUNKS = 10
RETURN_TO_PARAM = "returnTo"
"""Query (and logout form) parameter carrying the post-login/logout path."""
LOGIN_FORWARD_PARAMS = ("connection_id", "connection", "organization", "login_hint", "prompt")
"""The only query parameters the login route forwards to ``/authorize``."""
_CHUNK_NAME = re.compile(rf"^{re.escape(SESSION_COOKIE)}\.(\d+)$")


@dataclass(frozen=True)
class CookieSettings:
    """Attributes of every cookie the helpers set: HttpOnly always, SameSite=Lax
    (the callback is a top-level GET from SSOJet, which Lax permits), Secure
    whenever the app is served over https."""

    secure: bool
    path: str = "/"
    domain: Optional[str] = None
    samesite: Literal["Lax", "Strict"] = "Lax"
    httponly: bool = True

    @classmethod
    def for_config(cls, config: SSOJetConfig, secure: Optional[bool] = None) -> CookieSettings:
        return cls(secure=config.is_https if secure is None else secure)


@dataclass(frozen=True)
class CookieOp:
    """Set (``max_age`` > 0) or delete (``max_age`` == 0) one cookie."""

    name: str
    value: str
    max_age: int

    @property
    def delete(self) -> bool:
        return self.max_age == 0


def login_params(query: Mapping[str, str]) -> dict[str, str]:
    """The allowlisted login parameters present in ``query``; everything else is dropped."""
    picked: dict[str, str] = {}
    for name in LOGIN_FORWARD_PARAMS:
        value = query.get(name)
        if isinstance(value, str) and value != "":
            picked[name] = value
    return picked


def _present_chunks(cookies: Mapping[str, str]) -> list[int]:
    found = []
    for name in cookies:
        match = _CHUNK_NAME.match(name)
        if match and int(match.group(1)) < MAX_CHUNKS:
            found.append(int(match.group(1)))
    return sorted(found)


def read_session_value(cookies: Mapping[str, str]) -> Optional[str]:
    """The sealed session from a single cookie or from ordered chunk cookies."""
    solo = cookies.get(SESSION_COOKIE)
    if solo:
        return solo
    parts = []
    for i in range(MAX_CHUNKS):
        part = cookies.get(f"{SESSION_COOKIE}.{i}")
        if not part:
            break
        parts.append(part)
    return join_chunks(parts) if parts else None


def write_session_ops(sealed: str, cookies: Mapping[str, str], max_age: int) -> list[CookieOp]:
    chunks = chunk_value(sealed)
    if len(chunks) > MAX_CHUNKS:
        raise ValueError("The session is too large to store in cookies")
    present = _present_chunks(cookies)
    if len(chunks) == 1:
        ops = [CookieOp(SESSION_COOKIE, chunks[0], max_age)]
        ops += [CookieOp(f"{SESSION_COOKIE}.{i}", "", 0) for i in present]
        return ops
    ops = []
    if SESSION_COOKIE in cookies:
        ops.append(CookieOp(SESSION_COOKIE, "", 0))
    ops += [CookieOp(f"{SESSION_COOKIE}.{i}", chunk, max_age) for i, chunk in enumerate(chunks)]
    ops += [CookieOp(f"{SESSION_COOKIE}.{i}", "", 0) for i in present if i >= len(chunks)]
    return ops


def clear_session_ops(cookies: Mapping[str, str]) -> list[CookieOp]:
    ops = [CookieOp(SESSION_COOKIE, "", 0)]
    ops += [CookieOp(f"{SESSION_COOKIE}.{i}", "", 0) for i in _present_chunks(cookies)]
    return ops


def set_transaction_op(sealed: str) -> CookieOp:
    return CookieOp(TX_COOKIE, sealed, TRANSACTION_TTL)


def clear_transaction_op() -> CookieOp:
    return CookieOp(TX_COOKIE, "", 0)


def _origin_of(url: str) -> Optional[str]:
    parts = urlsplit(url)
    if not parts.scheme or not parts.netloc:
        return None
    return f"{parts.scheme}://{parts.netloc}".lower()


def is_same_origin_request(origin: Optional[str], referer: Optional[str], app_origin: str) -> bool:
    """CSRF check for state-changing requests (logout).

    Accepts a request only when its ``Origin`` (or, failing that, ``Referer``)
    is the app's own origin. Browsers send ``Origin`` on every cross-origin
    POST, so a forged cross-site form can never pass; a request carrying
    neither header is refused.
    """
    expected = app_origin.lower()
    if origin and origin != "null":
        return origin.lower() == expected
    if referer:
        return _origin_of(referer) == expected
    return False
