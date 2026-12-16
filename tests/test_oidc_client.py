"""The login flow against the in-process provider, for both the sync and async client."""

from __future__ import annotations

import time
from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import AnyClient, make_client, resolve
from mock_idp import APP_BASE_URL, CLIENT_ID, MockIdP
from ssojet import (
    CallbackError,
    ConfigError,
    DiscoveryError,
    Session,
    SessionError,
    TokenError,
)
from ssojet._crypto import pkce_challenge


def query(url: str) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


def login(oidc: AnyClient, idp: MockIdP, return_to: str = "/dashboard", **claims: object):
    start = resolve(oidc.start_login(return_to=return_to))
    params = idp.authorize(start.authorization_url, **claims)
    return start, params


def test_authorization_url_carries_pkce_state_and_nonce(oidc: AnyClient, idp: MockIdP) -> None:
    start = resolve(oidc.start_login(return_to="/x", authorization_params={"connection": "okta"}))
    q = query(start.authorization_url)
    assert q["response_type"] == "code"
    assert q["client_id"] == CLIENT_ID
    assert q["redirect_uri"] == f"{APP_BASE_URL}/auth/callback"
    assert q["scope"] == "openid profile email offline_access"
    assert q["code_challenge_method"] == "S256"
    assert q["connection"] == "okta"
    tx = oidc.read_transaction(start.transaction_cookie)
    # state, nonce and verifier: 32 random bytes each, base64url (43 chars).
    for value in (tx.state, tx.nonce, tx.code_verifier):
        assert len(value) == 43
    assert q["state"] == tx.state
    assert q["nonce"] == tx.nonce
    assert q["code_challenge"] == pkce_challenge(tx.code_verifier)
    assert tx.code_verifier not in start.authorization_url
    assert tx.return_to == "/x"


def test_each_login_gets_fresh_secrets(oidc: AnyClient) -> None:
    a = oidc.read_transaction(resolve(oidc.start_login()).transaction_cookie)
    b = oidc.read_transaction(resolve(oidc.start_login()).transaction_cookie)
    assert len({a.state, b.state, a.nonce, b.nonce, a.code_verifier, b.code_verifier}) == 6


@pytest.mark.parametrize(
    "param", ["state", "nonce", "client_id", "redirect_uri", "code_challenge", "scope", "response_type"]
)
def test_reserved_parameters_cannot_be_overridden(oidc: AnyClient, param: str) -> None:
    with pytest.raises(ConfigError, match=param):
        resolve(oidc.start_login(authorization_params={param: "evil"}))


def test_configured_authorization_params_are_sent(kind: str, idp: MockIdP) -> None:
    client = make_client(kind, idp, authorization_params={"organization": "org_1"})
    start = resolve(client.start_login(authorization_params={"prompt": "login"}))
    q = query(start.authorization_url)
    assert q["organization"] == "org_1"
    assert q["prompt"] == "login"


def test_open_redirect_return_to_is_neutralised(oidc: AnyClient) -> None:
    start = resolve(oidc.start_login(return_to="https://evil.test/"))
    assert oidc.read_transaction(start.transaction_cookie).return_to == "/"


def test_full_callback_creates_session(oidc: AnyClient, idp: MockIdP) -> None:
    start, params = login(oidc, idp)
    result = resolve(oidc.handle_callback(transaction_cookie=start.transaction_cookie, **params))
    assert result.return_to == "/dashboard"
    assert result.session.user["sub"] == "user_0123456789abcdef01234567"
    assert result.session.user["iss"] == idp.issuer
    assert result.session.refresh_token
    assert result.session.expires_at > time.time()
    opened = oidc.read_session(result.session_cookie)
    assert opened == result.session
    # Secrets never appear in repr.
    assert result.session.access_token not in repr(result)
    assert result.session.refresh_token not in repr(result.session)


def test_callback_with_idp_error(oidc: AnyClient) -> None:
    with pytest.raises(CallbackError) as info:
        resolve(
            oidc.handle_callback(
                code=None,
                state=None,
                transaction_cookie="x",
                error="access_denied",
                error_description="<script>",
            )
        )
    assert info.value.code == "idp_error"
    assert info.value.error == "access_denied"


def test_callback_requires_transaction_cookie(oidc: AnyClient, idp: MockIdP) -> None:
    _, params = login(oidc, idp)
    with pytest.raises(CallbackError) as info:
        resolve(oidc.handle_callback(transaction_cookie=None, **params))
    assert info.value.code == "missing_transaction"


def test_callback_requires_code(oidc: AnyClient, idp: MockIdP) -> None:
    start, params = login(oidc, idp)
    with pytest.raises(CallbackError) as info:
        resolve(
            oidc.handle_callback(
                code=None, state=params["state"], transaction_cookie=start.transaction_cookie
            )
        )
    assert info.value.code == "missing_code"


def test_state_mismatch_is_rejected_before_any_network_call(oidc: AnyClient, idp: MockIdP) -> None:
    start, params = login(oidc, idp)
    before = len(idp.requests)
    with pytest.raises(CallbackError) as info:
        resolve(
            oidc.handle_callback(
                code=params["code"], state="forged", transaction_cookie=start.transaction_cookie
            )
        )
    assert info.value.code == "state_mismatch"
    assert len(idp.requests) == before


def test_missing_state_is_rejected(oidc: AnyClient, idp: MockIdP) -> None:
    start, params = login(oidc, idp)
    with pytest.raises(CallbackError, match="State"):
        resolve(
            oidc.handle_callback(code=params["code"], state=None, transaction_cookie=start.transaction_cookie)
        )


def test_transaction_from_another_login_is_rejected(oidc: AnyClient, idp: MockIdP) -> None:
    _, params = login(oidc, idp)
    other = resolve(oidc.start_login())
    with pytest.raises(CallbackError, match="State"):
        resolve(oidc.handle_callback(transaction_cookie=other.transaction_cookie, **params))


def test_tampered_transaction_cookie(oidc: AnyClient, idp: MockIdP) -> None:
    start, params = login(oidc, idp)
    tampered = start.transaction_cookie[:-2] + ("A" if start.transaction_cookie[-2] != "A" else "B") + "x"
    with pytest.raises(CallbackError) as info:
        resolve(oidc.handle_callback(transaction_cookie=tampered, **params))
    assert info.value.code == "invalid_transaction"


def test_rfc9207_issuer_mismatch(oidc: AnyClient, idp: MockIdP) -> None:
    start, params = login(oidc, idp)
    with pytest.raises(CallbackError) as info:
        resolve(
            oidc.handle_callback(
                transaction_cookie=start.transaction_cookie, iss="https://evil.test/", **params
            )
        )
    assert info.value.code == "issuer_mismatch"
    start, params = login(oidc, idp)
    ok = resolve(oidc.handle_callback(transaction_cookie=start.transaction_cookie, iss=idp.issuer, **params))
    assert ok.session.sub


def test_code_exchange_failure(oidc: AnyClient, idp: MockIdP) -> None:
    start, params = login(oidc, idp)
    idp.codes.clear()
    with pytest.raises(TokenError, match="invalid_grant"):
        resolve(oidc.handle_callback(transaction_cookie=start.transaction_cookie, **params))


def test_code_exchange_sends_pkce_verifier_and_client_auth(oidc: AnyClient, idp: MockIdP) -> None:
    start, params = login(oidc, idp)
    resolve(oidc.handle_callback(transaction_cookie=start.transaction_cookie, **params))
    token_requests = [r for r in idp.requests if r.url.path == "/oauth2/token"]
    assert len(token_requests) == 1
    form = {k: v[0] for k, v in parse_qs(token_requests[0].content.decode()).items()}
    tx = oidc.read_transaction(start.transaction_cookie)
    assert form["code_verifier"] == tx.code_verifier
    assert form["grant_type"] == "authorization_code"
    assert token_requests[0].headers["authorization"].startswith("Basic ")


def test_nonce_mismatch_is_rejected(oidc: AnyClient, idp: MockIdP) -> None:
    start, params = login(oidc, idp, nonce="not-the-nonce")
    with pytest.raises(TokenError) as info:
        resolve(oidc.handle_callback(transaction_cookie=start.transaction_cookie, **params))
    assert info.value.code == "nonce_mismatch"


def test_missing_nonce_is_rejected(oidc: AnyClient, idp: MockIdP) -> None:
    start = resolve(oidc.start_login())
    params = idp.authorize(start.authorization_url)
    idp.id_token_override = idp.id_token()  # no nonce claim at all
    with pytest.raises(TokenError) as info:
        resolve(oidc.handle_callback(transaction_cookie=start.transaction_cookie, **params))
    assert info.value.code == "nonce_mismatch"


def test_token_response_without_id_token(
    oidc: AnyClient, idp: MockIdP, monkeypatch: pytest.MonkeyPatch
) -> None:
    start, params = login(oidc, idp)
    original = idp._issue

    def without_id_token(id_token: str) -> dict[str, object]:
        body = original(id_token)
        body.pop("id_token")
        return body

    monkeypatch.setattr(idp, "_issue", without_id_token)
    with pytest.raises(TokenError, match="id_token"):
        resolve(oidc.handle_callback(transaction_cookie=start.transaction_cookie, **params))


def test_read_session_rejects_other_tenant(kind: str, idp: MockIdP) -> None:
    client = make_client(kind, idp)
    session = Session(
        user={"sub": "u", "iss": "https://other.test/"}, access_token="a", id_token="i", expires_at=9999999999
    )
    with pytest.raises(SessionError, match="different tenant"):
        client.read_session(client.seal_session(session))


def test_read_session_rejects_other_application(kind: str, idp: MockIdP) -> None:
    client = make_client(kind, idp)
    session = Session(
        user={"sub": "u", "iss": idp.issuer, "aud": "another-app"},
        access_token="a",
        id_token="i",
        expires_at=9999999999,
    )
    with pytest.raises(SessionError, match="different application"):
        client.read_session(client.seal_session(session))
    listed = Session(
        user={"sub": "u", "iss": idp.issuer, "aud": ["x", CLIENT_ID]},
        access_token="a",
        id_token="i",
        expires_at=1,
    )
    assert client.read_session(client.seal_session(listed)).sub == "u"


def test_read_session_rejects_garbage(oidc: AnyClient) -> None:
    with pytest.raises(SessionError):
        oidc.read_session("not.a.sealed.value.x")


def test_get_access_token_returns_current_when_fresh(oidc: AnyClient, idp: MockIdP) -> None:
    start, params = login(oidc, idp)
    session = resolve(oidc.handle_callback(transaction_cookie=start.transaction_cookie, **params)).session
    result = resolve(oidc.get_access_token(session))
    assert result.changed is False
    assert result.access_token == session.access_token


def test_get_access_token_refreshes_near_expiry(oidc: AnyClient, idp: MockIdP) -> None:
    start, params = login(oidc, idp)
    session = resolve(oidc.handle_callback(transaction_cookie=start.transaction_cookie, **params)).session
    stale = session.with_tokens(access_token=session.access_token, expires_at=int(time.time()) + 10)
    result = resolve(oidc.get_access_token(stale))
    assert result.changed is True
    assert result.access_token != session.access_token
    assert result.session.refresh_token != session.refresh_token  # rotated
    assert result.session.user == session.user
    # A second caller holding the same (now rotated-away) refresh token shares the result.
    again = resolve(oidc.get_access_token(stale))
    assert again.access_token == result.access_token
    assert idp.count("/oauth2/token") == 2  # one code exchange, one refresh


def test_refresh_keeps_refresh_token_when_not_rotated(oidc: AnyClient, idp: MockIdP) -> None:
    idp.rotate_refresh_tokens = False
    start, params = login(oidc, idp)
    session = resolve(oidc.handle_callback(transaction_cookie=start.transaction_cookie, **params)).session
    tokens = resolve(oidc.refresh_tokens(session.refresh_token))
    assert tokens.refresh_token == session.refresh_token


def test_get_access_token_without_refresh_token(oidc: AnyClient) -> None:
    session = Session(user={"sub": "u"}, access_token="a", id_token="i", expires_at=0)
    with pytest.raises(TokenError) as info:
        resolve(oidc.get_access_token(session))
    assert info.value.code == "refresh_unavailable"


def test_refresh_failure(oidc: AnyClient) -> None:
    with pytest.raises(TokenError, match="invalid_grant"):
        resolve(oidc.refresh_tokens("rt_unknown"))


def test_userinfo(oidc: AnyClient) -> None:
    claims = resolve(oidc.userinfo("at_valid"))
    assert claims["email"] == "jane@acme.test"
    with pytest.raises(TokenError, match="401"):
        resolve(oidc.userinfo("bogus"))


def test_userinfo_without_endpoint(kind: str, idp: MockIdP) -> None:
    idp.discovery_override = {"userinfo_endpoint": None}
    client = make_client(kind, idp)
    with pytest.raises(DiscoveryError, match="userinfo"):
        resolve(client.userinfo("at_x"))


def test_logout_without_end_session_endpoint(oidc: AnyClient) -> None:
    result = resolve(oidc.logout(return_to="//evil.test", id_token="idt"))
    assert result.idp_logout_supported is False
    assert result.redirect_to == f"{APP_BASE_URL}/"


def test_logout_with_end_session_endpoint(kind: str, idp: MockIdP) -> None:
    idp.end_session = True
    client = make_client(kind, idp)
    result = resolve(client.logout(return_to="/bye", id_token="idt"))
    assert result.idp_logout_supported is True
    q = query(result.redirect_to)
    assert result.redirect_to.startswith(f"{idp.issuer}logout?")
    assert q == {
        "post_logout_redirect_uri": f"{APP_BASE_URL}/bye",
        "client_id": CLIENT_ID,
        "id_token_hint": "idt",
    }


def test_discovery_is_cached(oidc: AnyClient, idp: MockIdP) -> None:
    resolve(oidc.start_login())
    resolve(oidc.start_login())
    resolve(oidc.logout())
    assert idp.count("/.well-known/openid-configuration") == 1


def test_discovery_ttl_and_stale_fallback(kind: str, idp: MockIdP) -> None:
    client = make_client(kind, idp, discovery_ttl=0)
    first = resolve(client.get_metadata())
    idp.fail_discovery = 1
    # Expired but the re-fetch fails: the previous document keeps being served.
    assert resolve(client.get_metadata()) == first
    assert idp.count("/.well-known/openid-configuration") == 2
    idp.fail_discovery = 1
    with pytest.raises(DiscoveryError):
        resolve(client.get_metadata(force_refresh=True))


def test_discovery_failures(kind: str, idp: MockIdP) -> None:
    idp.fail_discovery = 1
    with pytest.raises(DiscoveryError, match="503"):
        resolve(make_client(kind, idp).get_metadata())
    idp.discovery_override = {"issuer": "https://evil.test/"}
    with pytest.raises(DiscoveryError, match="does not match"):
        resolve(make_client(kind, idp).get_metadata())
    idp.discovery_override = {"jwks_uri": ""}
    with pytest.raises(DiscoveryError, match="jwks_uri"):
        resolve(make_client(kind, idp).get_metadata())


def test_discovery_unreachable(kind: str, idp: MockIdP) -> None:
    client = make_client(kind, idp, domain="unknown.ssojet.test")
    with pytest.raises(DiscoveryError):
        resolve(client.get_metadata())


def test_custom_issuer_path_reads_discovery_under_it(kind: str, idp: MockIdP) -> None:
    client = make_client(kind, idp, issuer=f"https://{idp.domain}/v1")
    assert client.config.issuer == f"https://{idp.domain}/v1/"
    with pytest.raises(DiscoveryError):
        resolve(client.get_metadata())  # the mock serves discovery at the root only
    assert idp.requests[-1].url.path == "/v1/.well-known/openid-configuration"


def test_context_managers_close_owned_clients(idp: MockIdP) -> None:
    from conftest import client_kwargs
    from ssojet import AsyncSSOJetClient, SSOJetClient

    with SSOJetClient(**client_kwargs()) as sync_client:
        assert "client_test_123" in repr(sync_client)
        assert sync_client.redirect_uri.endswith("/auth/callback")

    async def run() -> None:
        async with AsyncSSOJetClient(**client_kwargs()) as async_client:
            assert async_client.config.domain == idp.domain

    resolve(run())
