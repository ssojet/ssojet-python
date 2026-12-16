"""Exceptions raised by the SSOJet SDK.

Every exception derives from :class:`SSOJetError` and carries a stable,
machine-readable ``code``. Messages never contain client secrets, tokens,
cookies or authorization headers.
"""

from __future__ import annotations

from typing import Optional

__all__ = [
    "AuthenticationError",
    "BadRequestError",
    "CallbackError",
    "ConfigError",
    "ConflictError",
    "DiscoveryError",
    "ManagementApiError",
    "NetworkError",
    "NotFoundError",
    "PermissionDeniedError",
    "RateLimitError",
    "SSOJetError",
    "ServerError",
    "SessionError",
    "TokenError",
    "WebhookVerificationError",
]


class SSOJetError(Exception):
    """Base class for every error raised by this package."""

    default_code = "ssojet_error"

    def __init__(self, message: str, *, code: Optional[str] = None) -> None:
        super().__init__(message)
        self.message = message
        self.code = code or self.default_code

    def __str__(self) -> str:
        return self.message


class ConfigError(SSOJetError):
    """The SDK was configured or called with invalid arguments."""

    default_code = "config_error"


class DiscoveryError(SSOJetError):
    """The OpenID Connect discovery document could not be read or was invalid."""

    default_code = "discovery_error"


class TokenError(SSOJetError):
    """A token request failed, or a token did not pass verification."""

    default_code = "token_error"


class SessionError(SSOJetError):
    """A sealed session or login transaction could not be opened."""

    default_code = "session_error"


class CallbackError(SSOJetError):
    """The redirect back from the identity provider was invalid or hostile.

    ``error`` and ``error_description`` are copied from the callback query
    string. They are attacker-controllable: escape them before display.
    """

    default_code = "callback_error"

    def __init__(
        self,
        message: str,
        *,
        code: Optional[str] = None,
        error: Optional[str] = None,
        error_description: Optional[str] = None,
    ) -> None:
        super().__init__(message, code=code)
        self.error = error
        self.error_description = error_description


class WebhookVerificationError(SSOJetError):
    """A webhook delivery failed signature or timestamp verification."""

    default_code = "webhook_verification_failed"


class ManagementApiError(SSOJetError):
    """A Management API request failed.

    ``status`` is the HTTP status (``0`` when the API could not be reached).
    ``code`` is SSOJet's error key where it sent one, otherwise one of
    ``api_error``, ``network_error``, ``rate_limited`` or ``last_owner``.
    ``error_code`` is SSOJet's numeric error code, when present.
    """

    default_code = "api_error"

    def __init__(
        self,
        message: str,
        *,
        status: int,
        code: Optional[str] = None,
        error_code: Optional[int] = None,
        request_id: Optional[str] = None,
        retry_after: Optional[float] = None,
    ) -> None:
        super().__init__(message, code=code)
        self.status = status
        self.error_code = error_code
        self.request_id = request_id
        self.retry_after = retry_after

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(status={self.status}, code={self.code!r}, "
            f"error_code={self.error_code!r}, message={self.message!r})"
        )


class BadRequestError(ManagementApiError):
    """HTTP 400 or 422: the request was malformed or failed validation."""


class AuthenticationError(ManagementApiError):
    """HTTP 401: the credentials or management token were rejected."""


class PermissionDeniedError(ManagementApiError):
    """HTTP 403: the token is valid but lacks the required scope."""


class NotFoundError(ManagementApiError):
    """HTTP 404: the resource does not exist."""


class ConflictError(ManagementApiError):
    """HTTP 409: the request conflicts with the current state."""


class RateLimitError(ManagementApiError):
    """The API rate limit was hit (HTTP 429, or SSOJet error code 1030)."""


class ServerError(ManagementApiError):
    """HTTP 5xx: SSOJet failed to handle the request."""


class NetworkError(ManagementApiError):
    """The API could not be reached, or the connection failed mid-request."""
