"""ID-token verification: every way a token can be wrong is refused."""

from __future__ import annotations

import base64
import json
import time

import jwt
import pytest

from conftest import AnyClient, make_client, resolve
from mock_idp import MockIdP, rsa_key
from ssojet import TokenError


def b64(data: dict[str, object]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def verify(client: AnyClient, token: str, nonce: str | None = None) -> dict[str, object]:
    return resolve(client.verify_id_token(token, nonce=nonce))  # type: ignore[no-any-return]


def test_valid_token(oidc: AnyClient, idp: MockIdP) -> None:
    claims = verify(oidc, idp.id_token(nonce="n1"), nonce="n1")
    assert claims["sub"] == "user_0123456789abcdef01234567"


def test_bad_signature(oidc: AnyClient, idp: MockIdP) -> None:
    token = idp.id_token()
    header, payload, sig = token.split(".")
    forged_payload = b64({**json.loads(base64.urlsafe_b64decode(payload + "==")), "sub": "admin"})
    with pytest.raises(TokenError) as info:
        verify(oidc, f"{header}.{forged_payload}.{sig}")
    assert info.value.code == "invalid_id_token"


def test_signed_by_unpublished_key_with_known_kid(oidc: AnyClient, idp: MockIdP) -> None:
    claims = idp.claims()
    token = jwt.encode(claims, rsa_key("attacker"), algorithm="RS256", headers={"kid": "key-1"})
    with pytest.raises(TokenError, match="Signature"):
        verify(oidc, token)


def test_wrong_issuer(oidc: AnyClient, idp: MockIdP) -> None:
    with pytest.raises(TokenError, match="(?i)issuer"):
        verify(oidc, idp.id_token(iss="https://evil.test/"))


def test_wrong_audience(oidc: AnyClient, idp: MockIdP) -> None:
    with pytest.raises(TokenError, match="(?i)audience"):
        verify(oidc, idp.id_token(aud="someone-else"))


def test_multiple_audiences_need_matching_azp(oidc: AnyClient, idp: MockIdP) -> None:
    with pytest.raises(TokenError, match="azp"):
        verify(oidc, idp.id_token(aud=[idp.client_id, "other"]))
    with pytest.raises(TokenError, match="azp"):
        verify(oidc, idp.id_token(aud=[idp.client_id, "other"], azp="other"))
    assert verify(oidc, idp.id_token(aud=[idp.client_id, "other"], azp=idp.client_id))


def test_expired(oidc: AnyClient, idp: MockIdP) -> None:
    now = int(time.time())
    with pytest.raises(TokenError) as info:
        verify(oidc, idp.id_token(iat=now - 3600, exp=now - 120))
    assert info.value.code == "id_token_expired"


def test_expiry_within_leeway_is_accepted(oidc: AnyClient, idp: MockIdP) -> None:
    now = int(time.time())
    assert verify(oidc, idp.id_token(iat=now - 600, exp=now - 30))


def test_not_yet_valid(oidc: AnyClient, idp: MockIdP) -> None:
    now = int(time.time())
    with pytest.raises(TokenError):
        verify(oidc, idp.id_token(nbf=now + 600))
    with pytest.raises(TokenError):
        verify(oidc, idp.id_token(iat=now + 600, exp=now + 1200))


@pytest.mark.parametrize("claim", ["exp", "iat", "sub", "aud", "iss"])
def test_required_claims(oidc: AnyClient, idp: MockIdP, claim: str) -> None:
    with pytest.raises(TokenError):
        verify(oidc, idp.id_token(**{claim: None}))


def test_empty_sub(oidc: AnyClient, idp: MockIdP) -> None:
    with pytest.raises(TokenError, match="sub"):
        verify(oidc, idp.id_token(sub=""))


def test_nonce_mismatch(oidc: AnyClient, idp: MockIdP) -> None:
    with pytest.raises(TokenError) as info:
        verify(oidc, idp.id_token(nonce="a"), nonce="b")
    assert info.value.code == "nonce_mismatch"


def test_alg_none_is_refused_without_fetching_keys(oidc: AnyClient, idp: MockIdP) -> None:
    token = f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64(idp.claims())}."
    with pytest.raises(TokenError, match="not allowed"):
        verify(oidc, token)
    assert idp.count("/.well-known/jwks.json") == 0


def test_hs256_key_confusion_is_refused(oidc: AnyClient, idp: MockIdP) -> None:
    token = jwt.encode(idp.claims(), "public-key-as-hmac-secret-0123456789", algorithm="HS256")
    with pytest.raises(TokenError, match="not allowed"):
        verify(oidc, token)


def test_malformed_token(oidc: AnyClient) -> None:
    with pytest.raises(TokenError, match="malformed"):
        verify(oidc, "not-a-jwt")


def test_unknown_kid_triggers_exactly_one_refetch(kind: str, idp: MockIdP) -> None:
    client = make_client(kind, idp)
    verify(client, idp.id_token())
    assert idp.count("/.well-known/jwks.json") == 1
    # The provider rotates to a new key.
    idp.published_kids = ["key-1", "key-2"]
    idp.signing_kid = "key-2"
    verify(client, idp.id_token())
    assert idp.count("/.well-known/jwks.json") == 2
    # A forged kid right after: refused from cache, no further request (cooldown).
    with pytest.raises(TokenError) as info:
        verify(client, idp.sign(idp.claims(), kid="forged"))
    assert info.value.code == "jwks_no_matching_key"
    assert idp.count("/.well-known/jwks.json") == 2


def test_unknown_kid_refetch_still_missing(kind: str, idp: MockIdP) -> None:
    client = make_client(kind, idp, jwks_cooldown=0)
    verify(client, idp.id_token())
    with pytest.raises(TokenError) as info:
        verify(client, idp.sign(idp.claims(), kid="forged"))
    assert info.value.code == "jwks_no_matching_key"
    assert idp.count("/.well-known/jwks.json") == 2


def test_jwks_cache_expires(kind: str, idp: MockIdP) -> None:
    client = make_client(kind, idp, jwks_max_age=0)
    verify(client, idp.id_token())
    verify(client, idp.id_token())
    assert idp.count("/.well-known/jwks.json") == 2


def test_token_without_kid_uses_single_key(oidc: AnyClient, idp: MockIdP) -> None:
    token = jwt.encode(idp.claims(), rsa_key("key-1"), algorithm="RS256")
    assert verify(oidc, token)
    idp.published_kids = ["key-1", "key-2"]
    other = make_client("sync", idp)
    with pytest.raises(TokenError):
        verify(other, token)


def test_jwks_errors(kind: str, idp: MockIdP, monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx

    original = idp.handle

    def broken(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("jwks.json"):
            return httpx.Response(500)
        return original(request)

    monkeypatch.setattr(idp, "handle", broken)
    with pytest.raises(TokenError, match="500"):
        verify(make_client(kind, idp), idp.id_token())

    def not_json(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("jwks.json"):
            return httpx.Response(200, text="<html>")
        return original(request)

    monkeypatch.setattr(idp, "handle", not_json)
    with pytest.raises(TokenError, match="JSON"):
        verify(make_client(kind, idp), idp.id_token())

    def no_keys(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("jwks.json"):
            return httpx.Response(200, json={"nope": []})
        return original(request)

    monkeypatch.setattr(idp, "handle", no_keys)
    with pytest.raises(TokenError, match="no keys"):
        verify(make_client(kind, idp), idp.id_token())

    def unreachable(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("jwks.json"):
            raise httpx.ConnectError("down")
        return original(request)

    monkeypatch.setattr(idp, "handle", unreachable)
    with pytest.raises(TokenError, match="Could not reach"):
        verify(make_client(kind, idp), idp.id_token())


def test_unusable_jwk(kind: str, idp: MockIdP, monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx

    original = idp.handle

    def bad_key(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("jwks.json"):
            return httpx.Response(200, json={"keys": [{"kty": "RSA", "kid": "key-1", "n": "AA", "e": "!"}]})
        return original(request)

    monkeypatch.setattr(idp, "handle", bad_key)
    with pytest.raises(TokenError, match="unusable"):
        verify(make_client(kind, idp), idp.id_token())
