"""I/O-free OpenID Connect logic shared by the sync and async clients."""

from __future__ import annotations

import base64
import hmac
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx
import jwt
from jwt import PyJWK

from ._version import __version__
from .config import SSOJetConfig
from .errors import ConfigError, DiscoveryError, TokenError
from .session import Session
from .transaction import Transaction

USER_AGENT = f"ssojet-python/{__version__}"
FALLBACK_EXPIRES_IN = 3600
ALLOWED_ALGORITHMS = ("RS256",)
"""SSOJet signs ID tokens with RS256. Nothing else, ``none`` included, is accepted."""

RESERVED_PARAMS = frozenset(
    {
        "response_type",
        "client_id",
        "redirect_uri",
        "scope",
        "state",
        "nonce",
        "code_challenge",
        "code_challenge_method",
    }
)
"""Set by the SDK on every authorization request; callers may not override them."""

_REQUIRED_METADATA = ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri")


@dataclass(frozen=True)
class OidcMetadata:
    """The fields of an OpenID Provider's discovery document this SDK uses."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    userinfo_endpoint: Optional[str] = None
    end_session_endpoint: Optional[str] = None
    """Absent on SSOJet today. Its presence is checked at runtime, never assumed."""
    revocation_endpoint: Optional[str] = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)


@dataclass(frozen=True)
class TokenSet:
    access_token: str = field(repr=False)
    expires_at: int
    """Absolute expiry, epoch seconds."""
    refresh_token: Optional[str] = field(default=None, repr=False)
    id_token: Optional[str] = field(default=None, repr=False)
    scope: Optional[str] = None
    token_type: Optional[str] = None


@dataclass(frozen=True)
class LoginStart:
    authorization_url: str
    """Redirect the browser here."""
    transaction_cookie: str = field(repr=False)
    """Sealed value to store in the short-lived transaction cookie."""


@dataclass(frozen=True)
class CallbackResult:
    session: Session
    session_cookie: str = field(repr=False)
    """Sealed value to store in the session cookie. Clear the transaction cookie too."""
    return_to: str
    """Same-origin path to redirect to; already sanitised."""


@dataclass(frozen=True)
class AccessTokenResult:
    access_token: str = field(repr=False)
    session: Session
    changed: bool
    """True when the tokens were refreshed and the session cookie must be rewritten."""


@dataclass(frozen=True)
class LogoutResult:
    redirect_to: str
    idp_logout_supported: bool
    """False when SSOJet advertises no ``end_session_endpoint``: only local
    cookies are cleared and the SSOJet session survives."""


def parse_metadata(response: httpx.Response, url: str, expected_issuer: str) -> OidcMetadata:
    if response.status_code != 200:
        raise DiscoveryError(f"Discovery request to {url} failed with HTTP {response.status_code}")
    try:
        data = response.json()
    except ValueError as exc:
        raise DiscoveryError(f"Discovery document at {url} was not valid JSON") from exc
    if not isinstance(data, dict):
        raise DiscoveryError(f"Discovery document at {url} was not a JSON object")
    for name in _REQUIRED_METADATA:
        if not isinstance(data.get(name), str) or data[name] == "":
            raise DiscoveryError(f'Discovery document at {url} is missing required field "{name}"')
    # OIDC Discovery 4.3: the returned issuer must match the one requested.
    if data["issuer"] != expected_issuer:
        raise DiscoveryError(
            f'Discovery issuer "{data["issuer"]}" does not match expected "{expected_issuer}"'
        )

    def optional(name: str) -> Optional[str]:
        value = data.get(name)
        return value if isinstance(value, str) and value else None

    return OidcMetadata(
        issuer=data["issuer"],
        authorization_endpoint=data["authorization_endpoint"],
        token_endpoint=data["token_endpoint"],
        jwks_uri=data["jwks_uri"],
        userinfo_endpoint=optional("userinfo_endpoint"),
        end_session_endpoint=optional("end_session_endpoint"),
        revocation_endpoint=optional("revocation_endpoint"),
        raw=data,
    )


def with_query(url: str, params: Mapping[str, str]) -> str:
    """Adds ``params`` to ``url``, replacing same-named existing parameters."""
    parts = urlsplit(url)
    existing = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k not in params]
    query = urlencode([*existing, *params.items()])
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def build_authorization_url(
    meta: OidcMetadata,
    config: SSOJetConfig,
    tx: Transaction,
    extra: Optional[Mapping[str, str]] = None,
) -> str:
    merged = {**config.authorization_params, **(extra or {})}
    for key in merged:
        if key in RESERVED_PARAMS:
            raise ConfigError(f'authorization_params may not override the reserved OIDC parameter "{key}"')
    params = {
        "response_type": "code",
        "client_id": config.client_id,
        "redirect_uri": config.redirect_uri,
        "scope": config.scope,
        "state": tx.state,
        "nonce": tx.nonce,
        "code_challenge": tx.code_challenge,
        "code_challenge_method": "S256",
    }
    for key, value in merged.items():
        params[key] = str(value)
    return with_query(meta.authorization_endpoint, params)


def basic_auth(client_id: str, client_secret: str) -> str:
    raw = f"{client_id}:{client_secret}".encode()
    return "Basic " + base64.b64encode(raw).decode("ascii")


def token_request_headers(config: SSOJetConfig) -> dict[str, str]:
    return {
        "content-type": "application/x-www-form-urlencoded",
        "accept": "application/json",
        "authorization": basic_auth(config.client_id, config.client_secret),
        "user-agent": USER_AGENT,
    }


def code_exchange_form(config: SSOJetConfig, code: str, code_verifier: str) -> dict[str, str]:
    return {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": config.redirect_uri,
        "code_verifier": code_verifier,
        "client_id": config.client_id,
    }


def refresh_form(config: SSOJetConfig, refresh_token: str) -> dict[str, str]:
    return {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": config.client_id,
    }


def parse_token_response(response: httpx.Response, *, now: Optional[int] = None) -> TokenSet:
    try:
        data = response.json()
    except ValueError as exc:
        raise TokenError(
            f"Token endpoint returned a non-JSON response (HTTP {response.status_code})"
        ) from exc
    if not isinstance(data, dict):
        raise TokenError(f"Token endpoint returned an unexpected body (HTTP {response.status_code})")
    if response.status_code != 200 or data.get("error"):
        error = data.get("error") or response.status_code
        desc = data.get("error_description")
        detail = f": {desc}" if isinstance(desc, str) and desc else ""
        raise TokenError(f'Token request failed with "{error}"{detail}', code="token_request_failed")
    access = data.get("access_token")
    if not isinstance(access, str) or not access:
        raise TokenError("Token endpoint response did not include an access_token")
    expires_in = data.get("expires_in")
    if not isinstance(expires_in, (int, float)) or isinstance(expires_in, bool) or expires_in <= 0:
        expires_in = FALLBACK_EXPIRES_IN
    issued = int(time.time()) if now is None else now

    def opt(name: str) -> Optional[str]:
        value = data.get(name)
        return value if isinstance(value, str) and value else None

    return TokenSet(
        access_token=access,
        expires_at=issued + int(expires_in),
        refresh_token=opt("refresh_token"),
        id_token=opt("id_token"),
        scope=opt("scope"),
        token_type=opt("token_type"),
    )


def unverified_header(token: str) -> dict[str, Any]:
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise TokenError("ID token is malformed", code="invalid_id_token") from exc
    alg = header.get("alg")
    # Decided before any key is fetched: "none", HS256 and friends never reach decode().
    if alg not in ALLOWED_ALGORITHMS:
        raise TokenError(f"ID token algorithm {alg!r} is not allowed", code="invalid_id_token")
    return header


def parse_jwks(response: httpx.Response, uri: str) -> list[dict[str, Any]]:
    if response.status_code != 200:
        raise TokenError(f"JWKS request to {uri} failed with HTTP {response.status_code}")
    try:
        data = response.json()
    except ValueError as exc:
        raise TokenError(f"JWKS at {uri} was not valid JSON") from exc
    keys = data.get("keys") if isinstance(data, dict) else None
    if not isinstance(keys, list):
        raise TokenError(f"JWKS at {uri} has no keys array")
    return [k for k in keys if isinstance(k, dict)]


def select_jwk(keys: Sequence[Mapping[str, Any]], kid: Optional[str]) -> Optional[Mapping[str, Any]]:
    """The signing key for ``kid``; with no ``kid``, the only RSA signing key, if exactly one."""
    candidates = [
        k
        for k in keys
        if k.get("kty") == "RSA"
        and k.get("use", "sig") == "sig"
        and k.get("alg", "RS256") in ALLOWED_ALGORITHMS
    ]
    if kid is not None:
        for key in candidates:
            if key.get("kid") == kid:
                return key
        return None
    return candidates[0] if len(candidates) == 1 else None


def verify_with_key(
    token: str,
    jwk: Mapping[str, Any],
    *,
    issuer: str,
    audience: str,
    leeway: int,
    nonce: Optional[str] = None,
) -> dict[str, Any]:
    """Verifies signature and claims. Raises :class:`TokenError` on any failure."""
    try:
        key = PyJWK(dict(jwk), algorithm="RS256").key
    except jwt.PyJWTError as exc:
        raise TokenError("The signing key in the JWKS is unusable", code="invalid_id_token") from exc
    try:
        claims: dict[str, Any] = jwt.decode(
            token,
            key=key,
            algorithms=list(ALLOWED_ALGORITHMS),
            audience=audience,
            issuer=issuer,
            leeway=leeway,
            options={"require": ["exp", "iat", "iss", "aud", "sub"], "verify_signature": True},
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenError("The ID token has expired", code="id_token_expired") from exc
    except jwt.PyJWTError as exc:
        raise TokenError(f"ID token verification failed: {exc}", code="invalid_id_token") from exc

    # Read only after the signature verified: unverified claims are never trusted.
    aud = claims.get("aud")
    azp = claims.get("azp")
    if isinstance(aud, list) and len(aud) > 1 and azp is None:
        raise TokenError("ID token has several audiences but no azp", code="invalid_id_token")
    if azp is not None and azp != audience:
        raise TokenError("ID token azp does not match the client ID", code="invalid_id_token")
    if nonce is not None:
        token_nonce = claims.get("nonce")
        if not isinstance(token_nonce, str) or not hmac.compare_digest(token_nonce.encode(), nonce.encode()):
            raise TokenError(
                "ID token nonce did not match the value from the login request",
                code="nonce_mismatch",
            )
    sub = claims.get("sub")
    if not isinstance(sub, str) or sub == "":
        raise TokenError('ID token is missing the required "sub" claim', code="invalid_id_token")
    return claims


def parse_userinfo(response: httpx.Response) -> dict[str, Any]:
    if response.status_code != 200:
        raise TokenError(f"Userinfo request failed with HTTP {response.status_code}")
    try:
        data = response.json()
    except ValueError as exc:
        raise TokenError("Userinfo response was not valid JSON") from exc
    if not isinstance(data, dict):
        raise TokenError("Userinfo response was not a JSON object")
    return data
