"""Django helper, end to end against the in-process provider."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import httpx
import pytest

django = pytest.importorskip("django")

from django.conf import settings

from conftest import client_kwargs
from mock_idp import APP_BASE_URL, CLIENT_ID, CLIENT_SECRET, DOMAIN, SESSION_SECRET, MockIdP

if not settings.configured:
    settings.configure(
        DEBUG=False,
        SECRET_KEY="django-test-key-not-secret-0123456789",
        ROOT_URLCONF=__name__,
        ALLOWED_HOSTS=["app.example.test"],
        USE_TZ=True,
        MIDDLEWARE=[
            "django.middleware.csrf.CsrfViewMiddleware",
            "ssojet.django.middleware.SSOJetMiddleware",
        ],
        INSTALLED_APPS=[],
        SSOJET={
            "DOMAIN": DOMAIN,
            "CLIENT_ID": CLIENT_ID,
            "CLIENT_SECRET": CLIENT_SECRET,
            "APP_BASE_URL": APP_BASE_URL,
            "SESSION_SECRETS": [SESSION_SECRET],
        },
    )
    django.setup()

from django.http import HttpRequest, HttpResponse, JsonResponse
from django.middleware.csrf import get_token
from django.test import Client
from django.urls import include, path

from ssojet import ConfigError, SessionError, SSOJetClient
from ssojet.django import get_access_token, get_client, login_required, reset_client
from ssojet.django import helpers as django_helpers


@login_required
def dashboard(request: HttpRequest) -> HttpResponse:
    return JsonResponse({"sub": request.ssojet_session.sub})  # type: ignore[attr-defined]


def token(request: HttpRequest) -> HttpResponse:
    return JsonResponse({"token": get_access_token(request)})


def csrf(request: HttpRequest) -> HttpResponse:
    return JsonResponse({"token": get_token(request)})


urlpatterns = [
    path("auth/", include("ssojet.django.urls")),
    path("dashboard", dashboard),
    path("token", token),
    path("csrf", csrf),
]

HOST = {"HTTP_HOST": "app.example.test", "secure": True}


@pytest.fixture
def wired(idp: MockIdP) -> Iterator[MockIdP]:
    django_helpers._client = SSOJetClient(
        http_client=httpx.Client(transport=idp.transport), **client_kwargs()
    )
    yield idp
    reset_client()


def sign_in(c: Client, idp: MockIdP, return_to: str = "/dashboard") -> Any:
    login = c.get("/auth/login", {"returnTo": return_to}, **HOST)
    assert login.status_code == 302
    params = idp.authorize(login["Location"])
    return c.get("/auth/callback", params, **HOST)


def test_full_login_logout_flow(wired: MockIdP) -> None:
    c = Client(enforce_csrf_checks=True)
    anonymous = c.get("/dashboard", **HOST)
    assert anonymous.status_code == 302
    assert anonymous["Location"] == "/auth/login?returnTo=%2Fdashboard"

    login = c.get("/auth/login", {"returnTo": "/dashboard"}, **HOST)
    tx = login.cookies["__ssojet_tx"]
    assert tx["httponly"] and tx["secure"] and tx["samesite"] == "Lax" and tx["max-age"] == 600
    params = wired.authorize(login["Location"])
    callback = c.get("/auth/callback", params, **HOST)
    assert callback.status_code == 302
    assert callback["Location"] == "/dashboard"
    assert callback.cookies["__ssojet_session"]["httponly"]
    assert callback.cookies["__ssojet_tx"]["max-age"] == 0

    assert c.get("/dashboard", **HOST).json() == {"sub": "user_0123456789abcdef01234567"}

    # Logout is POST-only and needs Django's CSRF token.
    assert c.get("/auth/logout", **HOST).status_code == 405
    assert c.post("/auth/logout", HTTP_ORIGIN=APP_BASE_URL, **HOST).status_code == 403
    csrf_token = c.get("/csrf", **HOST).json()["token"]
    evil = c.post("/auth/logout", HTTP_X_CSRFTOKEN=csrf_token, HTTP_ORIGIN="https://evil.test", **HOST)
    assert evil.status_code == 403
    out = c.post(
        "/auth/logout",
        {"returnTo": "/bye"},
        HTTP_X_CSRFTOKEN=csrf_token,
        HTTP_ORIGIN=APP_BASE_URL,
        **HOST,
    )
    assert out.status_code == 303
    assert out["Location"] == f"{APP_BASE_URL}/bye"
    cleared = out.cookies["__ssojet_session"]
    assert cleared["max-age"] == 0 and cleared["secure"] and cleared["httponly"]
    assert c.get("/dashboard", **HOST).status_code == 302


def test_callback_failure_and_open_redirect(wired: MockIdP) -> None:
    c = Client()
    c.get("/auth/login", **HOST)
    bad = c.get("/auth/callback", {"code": "c", "state": "forged", "error_description": "<b>x</b>"}, **HOST)
    assert bad.status_code == 400
    assert bad.content == b"Sign-in failed. Please try again."
    assert sign_in(c, wired, return_to="https://evil.test")["Location"] == "/"


def test_refresh_through_middleware(wired: MockIdP) -> None:
    wired.expires_in = 30
    c = Client()
    sign_in(c, wired)
    first = c.get("/token", **HOST)
    assert first.status_code == 200
    assert "__ssojet_session" in first.cookies
    assert c.get("/token", **HOST).json()["token"] != first.json()["token"]


def test_token_without_session(wired: MockIdP) -> None:
    with pytest.raises(SessionError):
        Client(raise_request_exception=True).get("/token", **HOST)


def test_garbage_cookie_is_anonymous(wired: MockIdP) -> None:
    c = Client()
    c.cookies["__ssojet_session"] = "garbage"
    assert c.get("/dashboard", **HOST).status_code == 302


def test_get_client_from_settings() -> None:
    reset_client()
    client = get_client()
    assert client.config.client_id == CLIENT_ID
    assert get_client() is client
    reset_client()
    original = settings.SSOJET
    try:
        settings.SSOJET = {**original, "BOGUS": 1}
        with pytest.raises(ConfigError, match="BOGUS"):
            get_client()
        settings.SSOJET = None
        with pytest.raises(ConfigError, match="dict"):
            get_client()
    finally:
        settings.SSOJET = original
        reset_client()


LOGIN_QUERY = {
    "connection_id": "conn_1",
    "connection": "acme-okta",
    "organization": "org 1&x=y",
    "login_hint": "jane+x@acme.com",
    "prompt": "login",
    "max_age": "0",
    "redirect_uri": "https://evil.test/cb",
    "foo": "bar",
}


def test_login_forwards_only_allowlisted_params(wired: MockIdP) -> None:
    from urllib.parse import parse_qs, urlsplit

    login = Client().get("/auth/login", {**LOGIN_QUERY, "returnTo": "/dashboard"}, **HOST)
    location = login["Location"]
    query = parse_qs(urlsplit(location).query)
    for name in ("connection_id", "connection", "organization", "login_hint", "prompt"):
        assert query[name] == [LOGIN_QUERY[name]]
    for dropped in ("max_age", "foo", "x", "returnTo"):
        assert dropped not in query
    assert query["redirect_uri"] == [f"{APP_BASE_URL}/auth/callback"]
    assert "login_hint=jane%2Bx%40acme.com" in location
    assert "organization=org+1%26x%3Dy" in location
