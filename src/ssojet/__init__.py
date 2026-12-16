"""The official SSOJet SDK for Python.

* :class:`SSOJetClient` / :class:`AsyncSSOJetClient`: sign users in with
  OpenID Connect (authorization code + PKCE), encrypted session cookies,
  ID-token verification and token refresh.
* :class:`ManagementClient` / :class:`AsyncManagementClient`: the Management
  API (users, organizations, members, roles, invitations, directories,
  admin portal, webhooks, events).
* :func:`verify_webhook`: verify a webhook delivery's signature.
* ``ssojet.flask``, ``ssojet.django``, ``ssojet.fastapi``: framework helpers
  (install the matching extra).
"""

from ._async.management import AsyncManagementClient
from ._async.oidc import AsyncSSOJetClient
from ._oidc import (
    AccessTokenResult,
    CallbackResult,
    LoginStart,
    LogoutResult,
    OidcMetadata,
    TokenSet,
)
from ._sync.management import ManagementClient
from ._sync.oidc import SSOJetClient
from ._version import __version__
from .config import SSOJetConfig
from .errors import (
    AuthenticationError,
    BadRequestError,
    CallbackError,
    ConfigError,
    ConflictError,
    DiscoveryError,
    ManagementApiError,
    NetworkError,
    NotFoundError,
    PermissionDeniedError,
    RateLimitError,
    ServerError,
    SessionError,
    SSOJetError,
    TokenError,
    WebhookVerificationError,
)
from .models import Page, Person
from .session import Session
from .transaction import sanitize_return_to
from .webhooks import sign_webhook, verify_webhook

SSOJetManagement = ManagementClient
"""Alias matching the name used by ``@ssojet/server-js``."""

__all__ = [
    "AccessTokenResult",
    "AsyncManagementClient",
    "AsyncSSOJetClient",
    "AuthenticationError",
    "BadRequestError",
    "CallbackError",
    "CallbackResult",
    "ConfigError",
    "ConflictError",
    "DiscoveryError",
    "LoginStart",
    "LogoutResult",
    "ManagementApiError",
    "ManagementClient",
    "NetworkError",
    "NotFoundError",
    "OidcMetadata",
    "Page",
    "PermissionDeniedError",
    "Person",
    "RateLimitError",
    "SSOJetClient",
    "SSOJetConfig",
    "SSOJetError",
    "SSOJetManagement",
    "ServerError",
    "Session",
    "SessionError",
    "TokenError",
    "TokenSet",
    "WebhookVerificationError",
    "__version__",
    "sanitize_return_to",
    "sign_webhook",
    "verify_webhook",
]
