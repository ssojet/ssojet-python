"""FastAPI helper, end to end against the in-process provider."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

fastapi = pytest.importorskip("fastapi")

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from conftest import client_kwargs
from mock_idp import APP_BASE_URL, MockIdP
from ssojet import AsyncSSOJetClient, ConfigError, Session
from ssojet.fastapi import SSOJetAuth


def make_app(idp: MockIdP) -> TestClient:
    client = AsyncSSOJetClient(http_client=httpx.AsyncClient(transport=idp.transport), **client_kwargs())
    auth = SSOJetAuth(client)
    app = FastAPI()
    app.include_router(auth.router)

    @app.get("/me")
    async def me(session: Session = Depends(auth.require_session)) -> dict[str, Any]:  # noqa: B008
        return {"sub": session.sub}

    @app.get("/maybe")
    async def maybe(session: Any = Depends(auth.optional_session)) -> dict[str, Any]:  # noqa: B008
        return {"signed_in": session is not None}

    @app.get("/token")
    async def token(value: str = Depends(auth.access_token)) -> dict[str, Any]:
        return {"token": value}

    return TestClient(app, base_url=APP_BASE_URL, follow_redirects=False)


def sign_in(tc: TestClient, idp: MockIdP, return_to: str = "/me") -> httpx.Response:
    login = tc.get("/auth/login", params={"returnTo": return_to})
    assert login.status_code == 302
    params = idp.authorize(login.headers["location"])
    return tc.get("/auth/callback", params=params)


def set_cookie_headers(response: httpx.Response) -> dict[str, str]:
    return {h.split("=", 1)[0]: h for h in response.headers.get_list("set-cookie")}


def test_full_login_logout_flow(idp: MockIdP) -> None:
    tc = make_app(idp)
    assert tc.get("/me").status_code == 401

    login = tc.get("/auth/login", params={"returnTo": "/me"})
    tx = set_cookie_headers(login)["__ssojet_tx"]
    for attr in ("HttpOnly", "Secure", "SameSite=lax", "Path=/", "Max-Age=600"):
        assert attr.lower() in tx.lower()
    params = idp.authorize(login.headers["location"])
    callback = tc.get("/auth/callback", params=params)
    assert callback.status_code == 302
    assert callback.headers["location"] == "/me"
    assert "httponly" in set_cookie_headers(callback)["__ssojet_session"].lower()

    assert tc.get("/me").json() == {"sub": "user_0123456789abcdef01234567"}
    assert tc.get("/maybe").json() == {"signed_in": True}

    assert tc.get("/auth/logout").status_code == 405
    assert tc.post("/auth/logout").status_code == 403
    assert tc.post("/auth/logout", headers={"origin": "https://evil.test"}).status_code == 403
    out = tc.post("/auth/logout", data={"returnTo": "/bye"}, headers={"origin": APP_BASE_URL})
    assert out.status_code == 303
    assert out.headers["location"] == f"{APP_BASE_URL}/bye"
    tc.cookies.clear()
    assert tc.get("/maybe").json() == {"signed_in": False}


def test_logout_with_query_return_to(idp: MockIdP) -> None:
    tc = make_app(idp)
    sign_in(tc, idp)
    out = tc.post("/auth/logout?returnTo=/x", headers={"referer": f"{APP_BASE_URL}/page"})
    assert out.headers["location"] == f"{APP_BASE_URL}/x"


def test_callback_failure(idp: MockIdP) -> None:
    tc = make_app(idp)
    tc.get("/auth/login")
    bad = tc.get("/auth/callback", params={"code": "c", "state": "forged"})
    assert bad.status_code == 400
    assert bad.text == "Sign-in failed. Please try again."


def test_open_redirect_is_blocked(idp: MockIdP) -> None:
    tc = make_app(idp)
    assert sign_in(tc, idp, return_to="//evil.test").headers["location"] == "/"


def test_access_token_dependency_refreshes(idp: MockIdP) -> None:
    idp.expires_in = 30
    tc = make_app(idp)
    sign_in(tc, idp)
    first = tc.get("/token")
    assert first.status_code == 200
    assert "__ssojet_session" in set_cookie_headers(first)
    assert tc.get("/token").json()["token"] != first.json()["token"]


def test_garbage_session_cookie(idp: MockIdP) -> None:
    tc = make_app(idp)
    tc.cookies.set("__ssojet_session", "garbage", domain="app.example.test")
    assert tc.get("/maybe").json() == {"signed_in": False}


def test_callback_path_must_match() -> None:
    client = AsyncSSOJetClient(**client_kwargs())
    with pytest.raises(ConfigError, match="callback_path"):
        SSOJetAuth(client, prefix="/oidc")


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


def test_login_forwards_only_allowlisted_params(idp: MockIdP) -> None:
    from urllib.parse import parse_qs, urlsplit

    tc = make_app(idp)
    login = tc.get("/auth/login", params={**LOGIN_QUERY, "returnTo": "/me"})
    location = login.headers["location"]
    query = parse_qs(urlsplit(location).query)
    for name in ("connection_id", "connection", "organization", "login_hint", "prompt"):
        assert query[name] == [LOGIN_QUERY[name]]
    for dropped in ("max_age", "foo", "x", "returnTo"):
        assert dropped not in query
    assert query["redirect_uri"] == [f"{APP_BASE_URL}/auth/callback"]
    assert "login_hint=jane%2Bx%40acme.com" in location
    assert "organization=org+1%26x%3Dy" in location


def test_login_return_to_query_param(idp: MockIdP) -> None:
    tc = make_app(idp)
    assert sign_in(tc, idp, return_to="/maybe").headers["location"] == "/maybe"
    login = tc.get("/auth/login", params={"return_to": "/maybe"})
    params = idp.authorize(login.headers["location"])
    assert tc.get("/auth/callback", params=params).headers["location"] == "/"
