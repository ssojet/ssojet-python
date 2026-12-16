"""Login with SSOJet: OpenID Connect authorization code flow with PKCE."""

from __future__ import annotations

import hashlib
import hmac
import time
from collections.abc import Mapping, Sequence
from typing import Any, Optional, Union

import httpx

from .._concurrency import AsyncLock
from .._oidc import (
    USER_AGENT,
    AccessTokenResult,
    CallbackResult,
    LoginStart,
    LogoutResult,
    OidcMetadata,
    TokenSet,
    build_authorization_url,
    code_exchange_form,
    parse_jwks,
    parse_metadata,
    parse_token_response,
    parse_userinfo,
    refresh_form,
    select_jwk,
    token_request_headers,
    unverified_header,
    verify_with_key,
    with_query,
)
from ..config import DEFAULT_CALLBACK_PATH, SSOJetConfig, validate_config
from ..errors import CallbackError, DiscoveryError, SessionError, TokenError
from ..session import Session, seal_session, unseal_session
from ..transaction import (
    Transaction,
    create_transaction,
    sanitize_return_to,
    seal_transaction,
    unseal_transaction,
)

__all__ = ["AsyncSSOJetClient"]

DEFAULT_TIMEOUT = 10.0
DEFAULT_DISCOVERY_TTL = 3600.0
DEFAULT_JWKS_MAX_AGE = 600.0
DEFAULT_JWKS_COOLDOWN = 30.0
REFRESH_REUSE_WINDOW = 30.0


class AsyncSSOJetClient:
    """Signs users in with SSOJet (OIDC authorization code + PKCE ``S256``).

    The client is framework-agnostic: it returns sealed cookie values and
    redirect URLs, and the caller (or one of the ``ssojet.flask``,
    ``ssojet.django`` and ``ssojet.fastapi`` helpers) sets the cookies.

    Discovery metadata and the JWKS are cached per client instance, so create
    one client at start-up and share it.
    """

    def __init__(
        self,
        *,
        domain: str,
        client_id: str,
        client_secret: str,
        app_base_url: str,
        session_secrets: Union[str, Sequence[str]],
        scope: Optional[str] = None,
        authorization_params: Optional[Mapping[str, str]] = None,
        clock_tolerance: int = 60,
        session_ttl: int = 60 * 60 * 24,
        callback_path: str = DEFAULT_CALLBACK_PATH,
        issuer: Optional[str] = None,
        http_client: Optional[httpx.AsyncClient] = None,
        timeout: float = DEFAULT_TIMEOUT,
        discovery_ttl: float = DEFAULT_DISCOVERY_TTL,
        jwks_max_age: float = DEFAULT_JWKS_MAX_AGE,
        jwks_cooldown: float = DEFAULT_JWKS_COOLDOWN,
    ) -> None:
        self.config: SSOJetConfig = validate_config(
            domain=domain,
            client_id=client_id,
            client_secret=client_secret,
            app_base_url=app_base_url,
            session_secrets=session_secrets,
            scope=scope,
            authorization_params=authorization_params,
            clock_tolerance=clock_tolerance,
            session_ttl=session_ttl,
            callback_path=callback_path,
            issuer=issuer,
        )
        self._owns_http = http_client is None
        self._http = http_client or httpx.AsyncClient(timeout=timeout, follow_redirects=False)
        self._discovery_ttl = discovery_ttl
        self._jwks_max_age = jwks_max_age
        # Do not lower in production: without a cooldown, tokens bearing random
        # `kid` values would force unbounded requests to the JWKS endpoint.
        self._jwks_cooldown = jwks_cooldown

        self._meta: Optional[OidcMetadata] = None
        self._meta_at = 0.0
        self._meta_lock = AsyncLock()
        self._jwks_uri: Optional[str] = None
        self._jwks: Optional[list[dict[str, Any]]] = None
        self._jwks_at = 0.0
        self._jwks_forced_at: Optional[float] = None
        self._jwks_lock = AsyncLock()
        self._refresh_lock = AsyncLock()
        self._recent_refreshes: dict[str, tuple[float, TokenSet]] = {}

    def __repr__(self) -> str:
        return f"{type(self).__name__}(domain={self.config.domain!r}, client_id={self.config.client_id!r})"

    @property
    def redirect_uri(self) -> str:
        return self.config.redirect_uri

    # ------------------------------------------------------------------ lifecycle

    async def aclose(self) -> None:
        if self._owns_http:
            await self._http.aclose()

    async def __aenter__(self) -> AsyncSSOJetClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    # ------------------------------------------------------------------ discovery

    async def get_metadata(self, *, force_refresh: bool = False) -> OidcMetadata:
        """The discovery document, cached for ``discovery_ttl`` seconds.

        A failed re-fetch keeps serving the previous document: a transient
        outage of the discovery endpoint must not break sign-in.
        """
        cached = self._fresh_meta()
        if cached is not None and not force_refresh:
            return cached
        async with self._meta_lock:
            cached = self._fresh_meta()
            if cached is not None and not force_refresh:
                return cached
            url = self.config.discovery_url
            try:
                response = await self._http.get(
                    url, headers={"accept": "application/json", "user-agent": USER_AGENT}
                )
            except httpx.HTTPError as exc:
                if self._meta is not None:
                    return self._meta
                raise DiscoveryError(f"Could not reach the discovery document at {url}") from exc
            try:
                meta = parse_metadata(response, url, self.config.discovery_issuer)
            except DiscoveryError:
                if self._meta is not None and not force_refresh:
                    return self._meta
                raise
            self._meta, self._meta_at = meta, time.monotonic()
            return meta

    def _fresh_meta(self) -> Optional[OidcMetadata]:
        if self._meta is not None and time.monotonic() - self._meta_at < self._discovery_ttl:
            return self._meta
        return None

    # ---------------------------------------------------------------------- login

    async def start_login(
        self,
        *,
        return_to: Optional[str] = "/",
        authorization_params: Optional[Mapping[str, str]] = None,
    ) -> LoginStart:
        """Builds the authorization URL and the sealed transaction cookie.

        ``authorization_params`` adds parameters such as ``connection``,
        ``organization``, ``login_hint`` or ``prompt``; the OIDC parameters the
        SDK sets itself cannot be overridden.
        """
        meta = await self.get_metadata()
        tx = create_transaction(return_to)
        url = build_authorization_url(meta, self.config, tx, authorization_params)
        return LoginStart(
            authorization_url=url,
            transaction_cookie=seal_transaction(tx, self.config.session_secrets),
        )

    def read_transaction(self, transaction_cookie: str) -> Transaction:
        """Opens a transaction cookie. Exposed for adapters and tests."""
        return unseal_transaction(transaction_cookie, self.config.session_secrets)

    async def handle_callback(
        self,
        *,
        code: Optional[str],
        state: Optional[str],
        transaction_cookie: Optional[str],
        error: Optional[str] = None,
        error_description: Optional[str] = None,
        iss: Optional[str] = None,
    ) -> CallbackResult:
        """Completes the login: checks state, exchanges the code, verifies the ID token.

        Pass the callback's query parameters and the transaction cookie. On
        success, store ``session_cookie``, clear the transaction cookie and
        redirect to ``return_to``. ``error``/``error_description`` come from an
        unauthenticated query string: the raised :class:`CallbackError` carries
        them, and they must be escaped before display.
        """
        if error:
            detail = f": {error_description}" if error_description else ""
            raise CallbackError(
                f'The identity provider returned "{error}"{detail}',
                code="idp_error",
                error=error,
                error_description=error_description,
            )
        if not transaction_cookie:
            raise CallbackError(
                "No login transaction cookie was present. The login may have expired "
                "or cookies may be blocked.",
                code="missing_transaction",
            )
        if not code:
            raise CallbackError("The callback did not include an authorization code", code="missing_code")
        try:
            tx = self.read_transaction(transaction_cookie)
        except SessionError as exc:
            raise CallbackError(
                "The login transaction cookie is invalid or has expired; restart the login",
                code="invalid_transaction",
            ) from exc
        # CSRF check, before any network call.
        if not state or not hmac.compare_digest(state.encode(), tx.state.encode()):
            raise CallbackError(
                "State parameter did not match the login request; the callback may be forged",
                code="state_mismatch",
            )

        meta = await self.get_metadata()
        # RFC 9207: when the IdP names itself in the callback, it must be the issuer we used.
        if iss is not None and iss != meta.issuer:
            raise CallbackError("The callback came from an unexpected issuer", code="issuer_mismatch")

        tokens = await self._token_request(
            meta.token_endpoint, code_exchange_form(self.config, code, tx.code_verifier)
        )
        if not tokens.id_token:
            raise TokenError(
                'Token response did not include an id_token. Ensure the "openid" scope is granted.'
            )
        claims = await self.verify_id_token(tokens.id_token, nonce=tx.nonce)
        session = Session(
            user=claims,
            access_token=tokens.access_token,
            id_token=tokens.id_token,
            expires_at=tokens.expires_at,
            refresh_token=tokens.refresh_token,
        )
        return CallbackResult(
            session=session,
            session_cookie=self.seal_session(session),
            return_to=tx.return_to,
        )

    # -------------------------------------------------------------------- tokens

    async def verify_id_token(self, id_token: str, *, nonce: Optional[str] = None) -> dict[str, Any]:
        """Verifies an ID token's RS256 signature (via JWKS), ``iss``, ``aud``,
        ``exp``/``nbf``/``iat`` (with ``clock_tolerance``) and, when given, ``nonce``."""
        header = unverified_header(id_token)
        kid = header.get("kid")
        meta = await self.get_metadata()
        jwk = await self._signing_key(meta.jwks_uri, kid if isinstance(kid, str) else None)
        return verify_with_key(
            id_token,
            jwk,
            issuer=self.config.issuer,
            audience=self.config.client_id,
            leeway=self.config.clock_tolerance,
            nonce=nonce,
        )

    async def _signing_key(self, jwks_uri: str, kid: Optional[str]) -> Mapping[str, Any]:
        async with self._jwks_lock:
            now = time.monotonic()
            cached_keys = self._jwks
            if (
                cached_keys is not None
                and self._jwks_uri == jwks_uri
                and now - self._jwks_at < self._jwks_max_age
            ):
                key = select_jwk(cached_keys, kid)
                if key is not None:
                    return key
                # Unknown kid: the keys may have rotated. Re-fetch, but at most
                # once per cooldown, so forged kids cannot hammer the endpoint.
                if self._jwks_forced_at is not None and now - self._jwks_forced_at < self._jwks_cooldown:
                    raise TokenError("No key in the JWKS matches the ID token", code="jwks_no_matching_key")
                self._jwks_forced_at = now
            keys = await self._fetch_jwks(jwks_uri)
            self._jwks, self._jwks_uri, self._jwks_at = keys, jwks_uri, time.monotonic()
            key = select_jwk(keys, kid)
            if key is None:
                raise TokenError("No key in the JWKS matches the ID token", code="jwks_no_matching_key")
            return key

    async def _fetch_jwks(self, uri: str) -> list[dict[str, Any]]:
        try:
            response = await self._http.get(
                uri, headers={"accept": "application/json", "user-agent": USER_AGENT}
            )
        except httpx.HTTPError as exc:
            raise TokenError(f"Could not reach the JWKS at {uri}") from exc
        return parse_jwks(response, uri)

    async def _token_request(self, endpoint: str, form: Mapping[str, str]) -> TokenSet:
        try:
            response = await self._http.post(
                endpoint, data=dict(form), headers=token_request_headers(self.config)
            )
        except httpx.HTTPError as exc:
            raise TokenError(f"Could not reach the token endpoint at {endpoint}") from exc
        return parse_token_response(response)

    async def refresh_tokens(self, refresh_token: str) -> TokenSet:
        """Uses a refresh token. Concurrent calls with the same token share one
        request, so parallel requests on an expired session do not race to
        rotate it."""
        key = hashlib.sha256(refresh_token.encode()).hexdigest()
        async with self._refresh_lock:
            now = time.monotonic()
            self._recent_refreshes = {
                k: v for k, v in self._recent_refreshes.items() if now - v[0] < REFRESH_REUSE_WINDOW
            }
            hit = self._recent_refreshes.get(key)
            if hit is not None:
                return hit[1]
            meta = await self.get_metadata()
            tokens = await self._token_request(meta.token_endpoint, refresh_form(self.config, refresh_token))
            if tokens.refresh_token is None:
                # Rotation is optional; without a new refresh token, keep the old one.
                tokens = TokenSet(
                    access_token=tokens.access_token,
                    expires_at=tokens.expires_at,
                    refresh_token=refresh_token,
                    id_token=tokens.id_token,
                    scope=tokens.scope,
                    token_type=tokens.token_type,
                )
            self._recent_refreshes[key] = (now, tokens)
            return tokens

    async def get_access_token(self, session: Session, *, skew: int = 60) -> AccessTokenResult:
        """A valid access token, refreshing when it is within ``skew`` seconds of expiry.

        When ``changed`` is true, re-seal ``session`` into the session cookie.
        """
        if session.expires_at - skew > int(time.time()):
            return AccessTokenResult(access_token=session.access_token, session=session, changed=False)
        if not session.refresh_token:
            raise TokenError(
                "The access token has expired and no refresh token is available. "
                'Request the "offline_access" scope to enable refresh.',
                code="refresh_unavailable",
            )
        tokens = await self.refresh_tokens(session.refresh_token)
        updated = session.with_tokens(
            access_token=tokens.access_token,
            expires_at=tokens.expires_at,
            refresh_token=tokens.refresh_token,
            id_token=tokens.id_token,
        )
        return AccessTokenResult(access_token=updated.access_token, session=updated, changed=True)

    async def userinfo(self, access_token: str) -> dict[str, Any]:
        """Claims from the userinfo endpoint for ``access_token``."""
        meta = await self.get_metadata()
        if not meta.userinfo_endpoint:
            raise DiscoveryError("The identity provider advertises no userinfo_endpoint")
        try:
            response = await self._http.get(
                meta.userinfo_endpoint,
                headers={
                    "authorization": f"Bearer {access_token}",
                    "accept": "application/json",
                    "user-agent": USER_AGENT,
                },
            )
        except httpx.HTTPError as exc:
            raise TokenError("Could not reach the userinfo endpoint") from exc
        return parse_userinfo(response)

    # ------------------------------------------------------------------- session

    def read_session(self, session_cookie: str) -> Session:
        """Opens a session cookie. Raises :class:`SessionError` if it is invalid."""
        session = unseal_session(session_cookie, self.config.session_secrets)
        if session.user.get("iss") != self.config.issuer:
            raise SessionError("Session was issued for a different tenant")
        aud = session.user.get("aud")
        audiences = aud if isinstance(aud, list) else [aud]
        if self.config.client_id not in audiences:
            raise SessionError("Session was issued for a different application")
        return session

    def seal_session(self, session: Session) -> str:
        return seal_session(session, self.config.session_secrets, self.config.session_ttl)

    # -------------------------------------------------------------------- logout

    async def logout(self, *, return_to: Optional[str] = "/", id_token: Optional[str] = None) -> LogoutResult:
        """Where to send the browser after clearing the local session cookies.

        SSOJet advertises no ``end_session_endpoint`` today, so this normally
        returns the app URL with ``idp_logout_supported=False``. Because it reads
        discovery at runtime, RP-initiated logout starts working as soon as the
        endpoint is published, with no SDK release.
        """
        return_url = f"{self.config.app_base_url}{sanitize_return_to(return_to)}"
        meta = await self.get_metadata()
        if not meta.end_session_endpoint:
            return LogoutResult(redirect_to=return_url, idp_logout_supported=False)
        params = {"post_logout_redirect_uri": return_url, "client_id": self.config.client_id}
        if id_token:
            params["id_token_hint"] = id_token
        return LogoutResult(
            redirect_to=with_query(meta.end_session_endpoint, params), idp_logout_supported=True
        )
