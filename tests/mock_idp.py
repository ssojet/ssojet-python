"""An in-process OpenID Provider for tests, served through ``httpx.MockTransport``.

It implements just enough of SSOJet's behaviour to run the real login flow
end to end: discovery, JWKS (with key rotation), the authorization endpoint
(as a function the test calls in place of a browser), the token endpoint
(authorization_code with PKCE S256 and client authentication, refresh_token),
userinfo and an optional end_session endpoint. Nothing leaves the process.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

DOMAIN = "tenant.auth.ssojet.test"
CLIENT_ID = "client_test_123"
CLIENT_SECRET = "client_secret_test_456"
APP_BASE_URL = "https://app.example.test"
SESSION_SECRET = "s3ss10n-secret-for-tests-0123456789abcdef"

_KEY_CACHE: dict[str, rsa.RSAPrivateKey] = {}


def rsa_key(kid: str) -> rsa.RSAPrivateKey:
    """RSA keys are slow to generate; each kid is made once per test run."""
    if kid not in _KEY_CACHE:
        _KEY_CACHE[kid] = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return _KEY_CACHE[kid]


def public_jwk(kid: str) -> dict[str, Any]:
    jwk = RSAAlgorithm.to_jwk(rsa_key(kid).public_key(), as_dict=True)
    jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
    return jwk


@dataclass
class PendingCode:
    nonce: str
    challenge: str
    redirect_uri: str
    claims: dict[str, Any]


@dataclass
class MockIdP:
    domain: str = DOMAIN
    client_id: str = CLIENT_ID
    client_secret: str = CLIENT_SECRET
    published_kids: list[str] = field(default_factory=lambda: ["key-1"])
    signing_kid: str = "key-1"
    end_session: bool = False
    expires_in: int = 3600
    rotate_refresh_tokens: bool = True
    codes: dict[str, PendingCode] = field(default_factory=dict)
    refresh_tokens: dict[str, str] = field(default_factory=dict)
    requests: list[httpx.Request] = field(default_factory=list)
    id_token_override: Optional[str] = None
    discovery_override: Optional[dict[str, Any]] = None
    fail_discovery: int = 0

    @property
    def issuer(self) -> str:
        return f"https://{self.domain}/"

    # ---------------------------------------------------------------- tokens

    def sign(
        self,
        claims: dict[str, Any],
        *,
        kid: Optional[str] = None,
        headers: Optional[dict[str, Any]] = None,
    ) -> str:
        use_kid = kid or self.signing_kid
        hdr = {"kid": use_kid, **(headers or {})}
        return jwt.encode(claims, rsa_key(use_kid), algorithm="RS256", headers=hdr)

    def claims(self, **overrides: Any) -> dict[str, Any]:
        now = int(time.time())
        base: dict[str, Any] = {
            "iss": self.issuer,
            "aud": self.client_id,
            "sub": "user_0123456789abcdef01234567",
            "email": "jane@acme.test",
            "iat": now,
            "exp": now + 300,
        }
        base.update(overrides)
        return {k: v for k, v in base.items() if v is not None}

    def id_token(self, **overrides: Any) -> str:
        return self.sign(self.claims(**overrides))

    # ------------------------------------------------------------- the "browser"

    def authorize(self, url: str, **claim_overrides: Any) -> dict[str, str]:
        """Plays the user signing in: validates the authorization request and
        returns the callback query parameters (code and state)."""
        parts = urlsplit(url)
        assert f"{parts.scheme}://{parts.netloc}/" == self.issuer
        q = {k: v[0] for k, v in parse_qs(parts.query).items()}
        assert q["response_type"] == "code"
        assert q["client_id"] == self.client_id
        assert q["code_challenge_method"] == "S256"
        assert "openid" in q["scope"].split()
        code = secrets.token_urlsafe(16)
        self.codes[code] = PendingCode(
            nonce=q["nonce"],
            challenge=q["code_challenge"],
            redirect_uri=q["redirect_uri"],
            claims=claim_overrides,
        )
        return {"code": code, "state": q["state"]}

    # ---------------------------------------------------------------- transport

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def count(self, path: str) -> int:
        return sum(1 for r in self.requests if r.url.path == path)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.host != self.domain:
            return httpx.Response(404)
        path = request.url.path
        if path == "/.well-known/openid-configuration":
            if self.fail_discovery > 0:
                self.fail_discovery -= 1
                return httpx.Response(503)
            doc = {
                "issuer": self.issuer,
                "authorization_endpoint": f"{self.issuer}authorize",
                "token_endpoint": f"{self.issuer}oauth2/token",
                "jwks_uri": f"{self.issuer}.well-known/jwks.json",
                "userinfo_endpoint": f"{self.issuer}userinfo",
                "code_challenge_methods_supported": ["S256"],
            }
            if self.end_session:
                doc["end_session_endpoint"] = f"{self.issuer}logout"
            if self.discovery_override is not None:
                doc.update(self.discovery_override)
            return httpx.Response(200, json=doc)
        if path == "/.well-known/jwks.json":
            return httpx.Response(200, json={"keys": [public_jwk(k) for k in self.published_kids]})
        if path == "/oauth2/token":
            return self._token(request)
        if path == "/userinfo":
            auth = request.headers.get("authorization", "")
            if not auth.startswith("Bearer at_"):
                return httpx.Response(401, json={"error": "invalid_token"})
            return httpx.Response(
                200, json={"sub": "user_0123456789abcdef01234567", "email": "jane@acme.test"}
            )
        return httpx.Response(404)

    def _token(self, request: httpx.Request) -> httpx.Response:
        expected = base64.b64encode(f"{self.client_id}:{self.client_secret}".encode()).decode()
        if request.headers.get("authorization") != f"Basic {expected}":
            return httpx.Response(401, json={"error": "invalid_client"})
        if request.headers.get("content-type") != "application/x-www-form-urlencoded":
            return httpx.Response(400, json={"error": "invalid_request"})
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        grant = form.get("grant_type")
        if grant == "authorization_code":
            pending = self.codes.pop(form.get("code", ""), None)
            if pending is None:
                return httpx.Response(400, json={"error": "invalid_grant", "error_description": "bad code"})
            verifier = form.get("code_verifier", "")
            digest = hashlib.sha256(verifier.encode()).digest()
            challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
            if challenge != pending.challenge:
                return httpx.Response(400, json={"error": "invalid_grant", "error_description": "PKCE"})
            if form.get("redirect_uri") != pending.redirect_uri:
                return httpx.Response(400, json={"error": "invalid_grant", "error_description": "redirect"})
            id_token = self.id_token_override or self.id_token(**{"nonce": pending.nonce, **pending.claims})
            return httpx.Response(200, json=self._issue(id_token))
        if grant == "refresh_token":
            presented = form.get("refresh_token", "")
            if presented not in self.refresh_tokens:
                return httpx.Response(400, json={"error": "invalid_grant"})
            if self.rotate_refresh_tokens:
                del self.refresh_tokens[presented]
            body = self._issue(self.id_token())
            if not self.rotate_refresh_tokens:
                body.pop("refresh_token")
            return httpx.Response(200, json=body)
        return httpx.Response(400, json={"error": "unsupported_grant_type"})

    def _issue(self, id_token: str) -> dict[str, Any]:
        refresh = "rt_" + secrets.token_urlsafe(12)
        self.refresh_tokens[refresh] = "user"
        return {
            "access_token": "at_" + secrets.token_urlsafe(12),
            "token_type": "Bearer",
            "expires_in": self.expires_in,
            "refresh_token": refresh,
            "id_token": id_token,
            "scope": "openid profile email offline_access",
        }


def decode_json(response: httpx.Response) -> Any:
    return json.loads(response.content)
