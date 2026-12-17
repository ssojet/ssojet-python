"""Flask helper, end to end against the in-process provider."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

flask = pytest.importorskip("flask")

from conftest import client_kwargs
from mock_idp import APP_BASE_URL, MockIdP
from ssojet import ConfigError, SSOJetClient
from ssojet.flask import SSOJetFlask, current_auth

HTTPS = {"base_url": APP_BASE_URL}


def make_app(idp: MockIdP, **client_overrides: Any) -> tuple[flask.Flask, SSOJetFlask]:
    client = SSOJetClient(
        http_client=httpx.Client(transport=idp.transport), **client_kwargs(**client_overrides)
    )
    app = flask.Flask(__name__)
    auth = SSOJetFlask(app, client)

    @app.get("/dashboard")
    @auth.login_required
    def dashboard() -> dict[str, Any]:
        assert auth.session is not None
        return {"sub": auth.session.sub, "email": auth.user["email"] if auth.user else None}

    @app.get("/token")
    @auth.login_required
    def token() -> dict[str, Any]:
        return {"token": auth.get_access_token(), "same": current_auth() is auth}

    @app.get("/public")
    def public() -> dict[str, Any]:
        return {"signed_in": auth.session is not None}

    return app, auth


def set_cookies(response: Any) -> dict[str, str]:
    return {h.split("=", 1)[0]: h for h in response.headers.getlist("Set-Cookie")}


def sign_in(tc: Any, idp: MockIdP, return_to: str = "/dashboard") -> Any:
    login = tc.get(f"/auth/login?returnTo={return_to}", **HTTPS)
    assert login.status_code == 302
    params = idp.authorize(login.headers["Location"])
    return tc.get(f"/auth/callback?code={params['code']}&state={params['state']}", **HTTPS)


def test_full_login_logout_flow(idp: MockIdP) -> None:
    app, _ = make_app(idp)
    tc = app.test_client()

    anonymous = tc.get("/dashboard", **HTTPS)
    assert anonymous.status_code == 302
    assert anonymous.headers["Location"] == "/auth/login?returnTo=%2Fdashboard"

    login = tc.get("/auth/login?returnTo=/dashboard", **HTTPS)
    assert login.status_code == 302
    assert login.headers["Cache-Control"] == "no-store"
    tx_cookie = set_cookies(login)["__ssojet_tx"]
    for attr in ("HttpOnly", "Secure", "SameSite=Lax", "Path=/", "Max-Age=600"):
        assert attr in tx_cookie
    params = idp.authorize(login.headers["Location"])

    callback = tc.get(f"/auth/callback?code={params['code']}&state={params['state']}", **HTTPS)
    assert callback.status_code == 302
    assert callback.headers["Location"] == "/dashboard"
    cookies = set_cookies(callback)
    assert "HttpOnly" in cookies["__ssojet_session"]
    assert "Secure" in cookies["__ssojet_session"]
    assert "SameSite=Lax" in cookies["__ssojet_session"]
    assert "Max-Age=0" in cookies["__ssojet_tx"] or "Expires=Thu, 01 Jan 1970" in cookies["__ssojet_tx"]

    page = tc.get("/dashboard", **HTTPS)
    assert page.status_code == 200
    assert page.get_json() == {"sub": "user_0123456789abcdef01234567", "email": "jane@acme.test"}

    # Logout: POST only, same-origin only.
    assert tc.get("/auth/logout", **HTTPS).status_code == 405
    assert tc.post("/auth/logout", **HTTPS).status_code == 403
    assert tc.post("/auth/logout", headers={"Origin": "https://evil.test"}, **HTTPS).status_code == 403
    assert tc.post("/auth/logout", headers={"Referer": "https://evil.test/x"}, **HTTPS).status_code == 403
    out = tc.post("/auth/logout", data={"returnTo": "//evil.test"}, headers={"Origin": APP_BASE_URL}, **HTTPS)
    assert out.status_code == 303
    assert out.headers["Location"] == f"{APP_BASE_URL}/"
    assert "__ssojet_session" in set_cookies(out)
    assert tc.get("/public", **HTTPS).get_json() == {"signed_in": False}


def test_logout_via_referer_and_idp_logout(idp: MockIdP) -> None:
    idp.end_session = True
    app, _ = make_app(idp)
    tc = app.test_client()
    sign_in(tc, idp)
    out = tc.post("/auth/logout?returnTo=/bye", headers={"Referer": f"{APP_BASE_URL}/settings"}, **HTTPS)
    assert out.status_code == 303
    q = parse_qs(urlsplit(out.headers["Location"]).query)
    assert q["post_logout_redirect_uri"] == [f"{APP_BASE_URL}/bye"]
    assert "id_token_hint" in q


def test_callback_failures_do_not_reflect_input(idp: MockIdP) -> None:
    app, _ = make_app(idp)
    tc = app.test_client()
    tc.get("/auth/login", **HTTPS)
    bad = tc.get("/auth/callback?code=x&state=forged", **HTTPS)
    assert bad.status_code == 400
    assert bad.get_data(as_text=True) == "Sign-in failed. Please try again."
    err = tc.get(
        "/auth/callback?error=access_denied&error_description=%3Cscript%3Ealert(1)%3C/script%3E", **HTTPS
    )
    assert err.status_code == 400
    assert "<script>" not in err.get_data(as_text=True)


def test_open_redirect_is_blocked(idp: MockIdP) -> None:
    app, _ = make_app(idp)
    tc = app.test_client()
    done = sign_in(tc, idp, return_to="https://evil.test")
    assert done.headers["Location"] == "/"


def test_access_token_refresh_rewrites_cookie(idp: MockIdP) -> None:
    idp.expires_in = 30  # within the 60 s refresh skew
    app, _ = make_app(idp)
    tc = app.test_client()
    sign_in(tc, idp)
    first = tc.get("/token", **HTTPS)
    assert first.status_code == 200
    assert first.get_json()["same"] is True
    assert "__ssojet_session" in set_cookies(first)
    second = tc.get("/token", **HTTPS)
    assert second.get_json()["token"] != first.get_json()["token"]


def test_tampered_session_cookie_is_ignored(idp: MockIdP) -> None:
    app, _ = make_app(idp)
    tc = app.test_client()
    tc.set_cookie("__ssojet_session", "garbage", domain="app.example.test")
    assert tc.get("/public", **HTTPS).get_json() == {"signed_in": False}


def test_callback_path_must_match(idp: MockIdP) -> None:
    client = SSOJetClient(**client_kwargs(callback_path="/oidc/callback"))
    with pytest.raises(ConfigError, match="callback_path"):
        SSOJetFlask(flask.Flask(__name__), client)
    ext = SSOJetFlask(url_prefix="/oidc")
    with pytest.raises(ConfigError):
        SSOJetFlask().init_app(flask.Flask(__name__))
    ext.init_app(flask.Flask(__name__), client)
    assert ext.client is client


def test_get_access_token_requires_session(idp: MockIdP) -> None:
    app, auth = make_app(idp)
    from werkzeug.exceptions import Unauthorized

    with app.test_request_context("/"), pytest.raises(Unauthorized):
        auth.get_access_token()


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
    app, _ = make_app(idp)
    tc = app.test_client()
    login = tc.get("/auth/login", query_string={**LOGIN_QUERY, "returnTo": "/dashboard"}, **HTTPS)
    location = login.headers["Location"]
    query = parse_qs(urlsplit(location).query)
    for name in ("connection_id", "connection", "organization", "login_hint", "prompt"):
        assert query[name] == [LOGIN_QUERY[name]]
    for dropped in ("max_age", "foo", "x", "returnTo"):
        assert dropped not in query
    assert query["redirect_uri"] == [f"{APP_BASE_URL}/auth/callback"]
    assert "login_hint=jane%2Bx%40acme.com" in location
    assert "organization=org+1%26x%3Dy" in location


def test_login_without_params_forwards_nothing_extra(idp: MockIdP) -> None:
    app, _ = make_app(idp)
    login = app.test_client().get("/auth/login?login_hint=", **HTTPS)
    assert "login_hint" not in parse_qs(urlsplit(login.headers["Location"]).query)
