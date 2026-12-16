"""PKCE, random values, sealing, sessions and the login transaction."""

from __future__ import annotations

import base64
import hashlib
import time

import pytest

from ssojet import Session, SessionError, sanitize_return_to
from ssojet._crypto import b64url_decode, b64url_encode, pkce_challenge, random_string, seal, unseal
from ssojet.session import chunk_value, join_chunks, seal_session, unseal_session
from ssojet.transaction import (
    TRANSACTION_TTL,
    Transaction,
    create_transaction,
    seal_transaction,
    unseal_transaction,
)

SECRET = "a-very-random-session-secret-0123456789"
OTHER = "another-random-session-secret-9876543210"

# Sealed by @ssojet/server-js (jose EncryptJWT, dir + A256GCM) under
# "interop-secret-0123456789-abcdefghijklmnop", expiring in 2100.
JOSE_SEALED_SESSION = (
    "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..bNGV1_0Nw9C1Ihdq.-k5K4ESehRpW2iAHuSuHELSOeNaQvbYpE4SHzUZVAM"
    "X1SDEc2Be3pSICYLbz75XK60V635gBLShfWCw0IJc2uLEPYE_b3UkN_opV3GWVznrfOl9R7SOHjNF405mVcudteNSCfsRP8-qCUCQx"
    "CTjvi5tRH3EEMO4lRjJ0qb4MtXzTjlO8U6DuZKhUrdbh6ze_S3wg44q0Pb7F3QqurhsKgDrFzxTvtO1hWNTqoCG3Enty.TleHgO4H"
    "ldtI7xXrrBxsjQ"
)


def test_pkce_challenge_matches_rfc7636_appendix_b() -> None:
    assert (
        pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
        == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    )


def test_random_string_entropy_and_alphabet() -> None:
    values = {random_string() for _ in range(200)}
    assert len(values) == 200
    for value in values:
        assert len(value) == 43
        assert len(b64url_decode(value)) == 32


def test_b64url_strictness() -> None:
    assert b64url_decode(b64url_encode(b"\xff\xfe")) == b"\xff\xfe"
    for bad in ("ab=", "a+b", "a/b", "a", "a b"):
        with pytest.raises(ValueError, match="base64url"):
            b64url_decode(bad)


def test_seal_roundtrip_and_key_rotation() -> None:
    token = seal({"x": 1}, OTHER, 60)
    assert unseal(token, [SECRET, OTHER])["x"] == 1
    with pytest.raises(ValueError, match="no configured secret"):
        unseal(token, [SECRET])


def test_seal_expiry() -> None:
    token = seal({"x": 1}, SECRET, 60, now=int(time.time()) - 120)
    with pytest.raises(ValueError, match="expired"):
        unseal(token, [SECRET])


@pytest.mark.parametrize(
    "mutate",
    [
        lambda t: t.replace(".", "", 1),  # wrong part count
        lambda t: t.split(".", 1)[0] + ".AAAA." + t.split(".", 2)[2],  # encrypted key present
        lambda t: (
            base64.urlsafe_b64encode(b'{"alg":"dir","enc":"A128GCM"}').rstrip(b"=").decode()
            + t[t.index(".") :]
        ),
        lambda t: (
            base64.urlsafe_b64encode(b'{"alg":"dir","enc":"A256GCM","zip":"DEF"}').rstrip(b"=").decode()
            + t[t.index(".") :]
        ),
        lambda t: t[:-4] + ("AAAA" if not t.endswith("AAAA") else "BBBB"),  # tag
        lambda t: t + "!",
    ],
)
def test_unseal_rejects_tampering(mutate) -> None:  # type: ignore[no-untyped-def]
    token = seal({"x": 1}, SECRET, 60)
    with pytest.raises(ValueError, match="malformed|unsupported|no configured secret"):
        unseal(mutate(token), [SECRET])


def test_unseal_rejects_non_object_or_missing_exp() -> None:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from ssojet._crypto import _HEADER_B64, derive_key

    def craft(plaintext: bytes) -> str:
        iv = b"\x00" * 12
        out = AESGCM(derive_key(SECRET)).encrypt(iv, plaintext, _HEADER_B64.encode())
        return ".".join(
            [_HEADER_B64, "", b64url_encode(iv), b64url_encode(out[:-16]), b64url_encode(out[-16:])]
        )

    with pytest.raises(ValueError, match="object"):
        unseal(craft(b"[1]"), [SECRET])
    with pytest.raises(ValueError, match="expired"):
        unseal(craft(b'{"x":1}'), [SECRET])


def test_derive_key_is_sha256_like_server_js() -> None:
    from ssojet._crypto import derive_key

    assert derive_key("abc") == hashlib.sha256(b"abc").digest()


def test_opens_a_session_sealed_by_server_js() -> None:
    session = unseal_session(JOSE_SEALED_SESSION, ["interop-secret-0123456789-abcdefghijklmnop"])
    assert session.sub == "user_1"
    assert session.access_token == "at"
    assert session.refresh_token == "rt"
    assert session.expires_at == 4102444800


def test_session_roundtrip_and_wire_format() -> None:
    session = Session(user={"sub": "u1", "iss": "i"}, access_token="a", id_token="t", expires_at=10)
    assert session.to_dict() == {
        "user": {"sub": "u1", "iss": "i"},
        "accessToken": "a",
        "idToken": "t",
        "expiresAt": 10,
    }
    sealed = seal_session(session, [SECRET], 60)
    assert unseal_session(sealed, [OTHER, SECRET]) == session
    with pytest.raises(SessionError, match="decrypted"):
        unseal_session(sealed, [OTHER])
    with pytest.raises(SessionError):
        unseal_session(sealed, [])
    with pytest.raises(SessionError):
        seal_session(session, [], 60)


@pytest.mark.parametrize(
    "payload",
    [
        {"user": "x", "accessToken": "a", "idToken": "t", "expiresAt": 1},
        {"user": {"sub": 1}, "accessToken": "a", "idToken": "t", "expiresAt": 1},
        {"user": {"sub": "u"}, "accessToken": None, "idToken": "t", "expiresAt": 1},
        {"user": {"sub": "u"}, "accessToken": "a", "idToken": "t", "expiresAt": True},
        {"user": {"sub": "u"}, "accessToken": "a", "idToken": "t", "expiresAt": 1, "refreshToken": 5},
    ],
)
def test_malformed_session_payloads(payload: dict[str, object]) -> None:
    with pytest.raises(SessionError, match="malformed"):
        Session.from_dict(payload)


def test_with_tokens_keeps_previous_values() -> None:
    s = Session(user={"sub": "u"}, access_token="a", id_token="t", expires_at=1, refresh_token="r")
    s2 = s.with_tokens(access_token="a2", expires_at=2)
    assert (s2.access_token, s2.refresh_token, s2.id_token, s2.expires_at) == ("a2", "r", "t", 2)


def test_chunking() -> None:
    assert chunk_value("abc", 10) == ["abc"]
    parts = chunk_value("x" * 25, 10)
    assert [len(p) for p in parts] == [10, 10, 5]
    assert join_chunks(parts) == "x" * 25


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, "/"),
        ("/", "/"),
        ("/dashboard?tab=1#x", "/dashboard?tab=1#x"),
        ("//evil.test", "/"),
        ("/\\evil.test", "/"),
        ("https://evil.test/", "/"),
        ("javascript:alert(1)", "/"),
        ("dashboard", "/"),
        ("/a\tb", "/"),
        ("/a\nb", "/"),
        ("/a\x7fb", "/"),
        ("", "/"),
        (123, "/"),
    ],
)
def test_sanitize_return_to(value: object, expected: str) -> None:
    assert sanitize_return_to(value) == expected  # type: ignore[arg-type]


def test_transaction_seal_roundtrip() -> None:
    tx = create_transaction("//evil")
    assert tx.return_to == "/"
    assert tx.state not in repr(tx)
    sealed = seal_transaction(tx, [SECRET])
    opened = unseal_transaction(sealed, [SECRET])
    assert opened == tx
    assert opened.code_challenge == pkce_challenge(tx.code_verifier)
    with pytest.raises(SessionError):
        unseal_transaction(sealed, [OTHER])
    with pytest.raises(SessionError):
        seal_transaction(tx, [])
    expired = seal(
        {"state": "s", "nonce": "n", "codeVerifier": "v", "returnTo": "/"},
        SECRET,
        TRANSACTION_TTL,
        now=int(time.time()) - TRANSACTION_TTL - 1,
    )
    with pytest.raises(SessionError, match="expired"):
        unseal_transaction(expired, [SECRET])
    incomplete = seal({"state": "s", "nonce": "", "codeVerifier": "v", "returnTo": "/"}, SECRET, 60)
    with pytest.raises(SessionError, match="incomplete"):
        unseal_transaction(incomplete, [SECRET])
    assert isinstance(opened, Transaction)
