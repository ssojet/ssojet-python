"""Configuration for the login (OIDC) client."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Optional, Union
from urllib.parse import urlsplit

from .errors import ConfigError

__all__ = ["DEFAULT_CALLBACK_PATH", "DEFAULT_SCOPE", "SSOJetConfig", "validate_config"]

DEFAULT_SCOPE = "openid profile email offline_access"
DEFAULT_CALLBACK_PATH = "/auth/callback"
DEFAULT_CLOCK_TOLERANCE = 60
DEFAULT_SESSION_TTL = 60 * 60 * 24
MIN_SECRET_LENGTH = 32
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


@dataclass(frozen=True)
class SSOJetConfig:
    """Validated configuration. Build it with :func:`validate_config`."""

    domain: str
    client_id: str
    client_secret: str = field(repr=False)
    app_base_url: str
    session_secrets: tuple[str, ...] = field(repr=False)
    scope: str
    authorization_params: Mapping[str, str]
    clock_tolerance: int
    session_ttl: int
    callback_path: str
    issuer: str
    """The ``iss`` every ID token and session must carry."""
    discovery_issuer: str
    """The issuer the discovery document must declare (OIDC Discovery 4.3)."""
    discovery_url: str

    @property
    def redirect_uri(self) -> str:
        return f"{self.app_base_url}{self.callback_path}"

    @property
    def app_origin(self) -> str:
        parts = urlsplit(self.app_base_url)
        return f"{parts.scheme}://{parts.netloc}"

    @property
    def is_https(self) -> bool:
        return self.app_base_url.startswith("https://")

    @property
    def is_local(self) -> bool:
        return (urlsplit(self.app_base_url).hostname or "") in _LOCAL_HOSTS


def _require(value: Optional[str], name: str) -> str:
    if not isinstance(value, str) or value.strip() == "":
        raise ConfigError(f"Missing required configuration: {name}")
    return value.strip()


def _is_degenerate(secret: str) -> bool:
    return secret.strip() == "" or len(set(secret)) == 1


def _resolve_issuer(domain: str, configured: Optional[str]) -> tuple[str, str]:
    """Returns ``(issuer, discovery_issuer)``; same rules as server-js.

    Default: both are ``https://<domain>/``. An issuer on the same host (e.g.
    ``https://<domain>/v1/``) has its discovery document under it. Any other
    value is a custom token issuer: discovery stays on the domain, and only
    the tokens' ``iss`` is checked against it.
    """
    root = f"https://{domain}/"
    if configured is None:
        return root, root
    value = configured.strip()
    if value == "":
        raise ConfigError("issuer must not be empty when set")
    parts = urlsplit(value)
    if parts.netloc == domain:
        if parts.scheme != "https":
            raise ConfigError("issuer on the SSOJet domain must use https")
        if parts.query or parts.fragment:
            raise ConfigError("issuer must not contain a query or fragment")
        with_slash = f"https://{parts.netloc}{parts.path.rstrip('/')}/"
        return with_slash, with_slash
    return value, root


def validate_config(
    *,
    domain: str,
    client_id: str,
    client_secret: str,
    app_base_url: str,
    session_secrets: Union[str, Sequence[str]],
    scope: Optional[str] = None,
    authorization_params: Optional[Mapping[str, str]] = None,
    clock_tolerance: int = DEFAULT_CLOCK_TOLERANCE,
    session_ttl: int = DEFAULT_SESSION_TTL,
    callback_path: str = DEFAULT_CALLBACK_PATH,
    issuer: Optional[str] = None,
) -> SSOJetConfig:
    """Validates and normalises configuration. Raises :class:`ConfigError`."""
    host = _require(domain, "domain")
    for prefix in ("https://", "http://"):
        if host.lower().startswith(prefix):
            host = host[len(prefix) :]
    host = host.rstrip("/")
    if host == "":
        raise ConfigError("Missing required configuration: domain")
    if "/" in host or "?" in host or "#" in host or "@" in host or " " in host:
        raise ConfigError("domain must be a bare host name, e.g. acme.auth.ssojet.com")

    base = _require(app_base_url, "app_base_url").rstrip("/")
    parts = urlsplit(base)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ConfigError("app_base_url must be an absolute http(s) URL")
    if parts.query or parts.fragment:
        raise ConfigError("app_base_url must not contain a query or fragment")
    if parts.scheme == "http" and (parts.hostname or "") not in _LOCAL_HOSTS:
        raise ConfigError("app_base_url must use https (http is allowed for localhost only)")

    secrets_list = [session_secrets] if isinstance(session_secrets, str) else list(session_secrets)
    if not secrets_list:
        raise ConfigError("At least one entry in session_secrets is required")
    for secret in secrets_list:
        if not isinstance(secret, str) or len(secret) < MIN_SECRET_LENGTH:
            raise ConfigError(f"Each session secret must be at least {MIN_SECRET_LENGTH} characters")
        if _is_degenerate(secret):
            raise ConfigError(
                "Each session secret must not be entirely whitespace or a single repeated character"
            )

    if not callback_path.startswith("/") or callback_path.startswith("//"):
        raise ConfigError("callback_path must be an absolute path such as /auth/callback")
    if clock_tolerance < 0 or clock_tolerance > 300:
        raise ConfigError("clock_tolerance must be between 0 and 300 seconds")
    if session_ttl <= 0:
        raise ConfigError("session_ttl must be positive")

    iss, discovery_iss = _resolve_issuer(host, issuer)
    return SSOJetConfig(
        domain=host,
        client_id=_require(client_id, "client_id"),
        client_secret=_require(client_secret, "client_secret"),
        app_base_url=base,
        session_secrets=tuple(secrets_list),
        scope=scope if scope is not None else DEFAULT_SCOPE,
        authorization_params=dict(authorization_params or {}),
        clock_tolerance=clock_tolerance,
        session_ttl=session_ttl,
        callback_path=callback_path,
        issuer=iss,
        discovery_issuer=discovery_iss,
        discovery_url=f"{discovery_iss}.well-known/openid-configuration",
    )
