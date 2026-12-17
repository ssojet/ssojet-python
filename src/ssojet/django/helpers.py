"""Client construction from settings, the session accessor and decorators."""

from __future__ import annotations

import functools
import threading
from typing import Any, Callable, Optional, TypeVar, cast
from urllib.parse import urlencode

from django.conf import settings
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
from django.urls import reverse

from .. import _web
from .._sync.oidc import SSOJetClient
from ..errors import ConfigError, SessionError
from ..session import Session
from ..transaction import sanitize_return_to

F = TypeVar("F", bound=Callable[..., HttpResponse])

_lock = threading.Lock()
_client: Optional[SSOJetClient] = None

_SETTING_ARGS = {
    "DOMAIN": "domain",
    "CLIENT_ID": "client_id",
    "CLIENT_SECRET": "client_secret",
    "APP_BASE_URL": "app_base_url",
    "SESSION_SECRETS": "session_secrets",
    "SCOPE": "scope",
    "AUTHORIZATION_PARAMS": "authorization_params",
    "CLOCK_TOLERANCE": "clock_tolerance",
    "SESSION_TTL": "session_ttl",
    "CALLBACK_PATH": "callback_path",
    "ISSUER": "issuer",
}


def get_client() -> SSOJetClient:
    """The process-wide client built from ``settings.SSOJET`` (created once)."""
    global _client
    if _client is None:
        with _lock:
            if _client is None:
                conf = getattr(settings, "SSOJET", None)
                if not isinstance(conf, dict):
                    raise ConfigError("settings.SSOJET must be a dict")
                unknown = set(conf) - set(_SETTING_ARGS) - {"COOKIE_SECURE"}
                if unknown:
                    raise ConfigError(f"Unknown SSOJET settings: {', '.join(sorted(unknown))}")
                kwargs: dict[str, Any] = {arg: conf[key] for key, arg in _SETTING_ARGS.items() if key in conf}
                _client = SSOJetClient(**kwargs)
    return _client


def reset_client() -> None:
    """Forgets the cached client (for tests, or after changing settings)."""
    global _client
    with _lock:
        _client = None


def cookie_settings() -> _web.CookieSettings:
    conf = getattr(settings, "SSOJET", {}) or {}
    secure = conf.get("COOKIE_SECURE") if isinstance(conf, dict) else None
    return _web.CookieSettings.for_config(get_client().config, secure)


def apply_cookies(response: HttpResponse, ops: list[_web.CookieOp]) -> HttpResponse:
    cookies = cookie_settings()
    for op in ops:
        if op.delete:
            response.delete_cookie(
                op.name, path=cookies.path, domain=cookies.domain, samesite=cookies.samesite
            )
            # delete_cookie sets Secure only for __Secure-/__Host- names; keep attributes consistent.
            response.cookies[op.name]["secure"] = cookies.secure
            response.cookies[op.name]["httponly"] = True
        else:
            response.set_cookie(
                op.name,
                op.value,
                max_age=op.max_age,
                path=cookies.path,
                domain=cookies.domain,
                secure=cookies.secure,
                httponly=True,
                samesite=cookies.samesite,
            )
    return response


def read_session(request: HttpRequest) -> Optional[Session]:
    value = _web.read_session_value(request.COOKIES)
    if not value:
        return None
    try:
        return get_client().read_session(value)
    except SessionError:
        return None


def get_session(request: HttpRequest) -> Optional[Session]:
    """The signed-in session for ``request`` (cached on the request)."""
    if not hasattr(request, "_ssojet_session"):
        request._ssojet_session = read_session(request)  # type: ignore[attr-defined]
    return cast(Optional[Session], request._ssojet_session)  # type: ignore[attr-defined]


def get_access_token(request: HttpRequest) -> str:
    """A valid access token, refreshed when near expiry. With
    ``SSOJetMiddleware`` installed the refreshed session cookie is written to
    the response automatically."""
    session = get_session(request)
    if session is None:
        raise SessionError("No one is signed in")
    result = get_client().get_access_token(session)
    if result.changed:
        request._ssojet_session = result.session  # type: ignore[attr-defined]
        request._ssojet_pending = result.session  # type: ignore[attr-defined]
    return result.access_token


def login_required(view: F) -> F:
    """Redirects anonymous visitors to the SSOJet login, then back."""

    @functools.wraps(view)
    def wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        if get_session(request) is None:
            target = sanitize_return_to(request.get_full_path())
            login_url = reverse("ssojet:login")
            return HttpResponseRedirect(f"{login_url}?{urlencode({_web.RETURN_TO_PARAM: target})}")
        return view(request, *args, **kwargs)

    return cast(F, wrapper)
