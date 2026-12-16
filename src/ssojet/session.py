"""The signed-in session, sealed into an encrypted cookie."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Optional

from ._crypto import seal, unseal
from .errors import SessionError

__all__ = ["MAX_COOKIE_BYTES", "Session", "chunk_value", "join_chunks", "seal_session", "unseal_session"]

MAX_COOKIE_BYTES = 3800
"""Browsers cap a cookie near 4096 bytes including name and attributes."""


@dataclass(frozen=True)
class Session:
    """A signed-in user: verified ID-token claims plus the token set."""

    user: Mapping[str, Any]
    """Claims from the verified ID token. ``user["sub"]`` is the user ID."""
    access_token: str = field(repr=False)
    id_token: str = field(repr=False)
    expires_at: int
    """Access-token expiry, epoch seconds."""
    refresh_token: Optional[str] = field(default=None, repr=False)

    @property
    def sub(self) -> str:
        return str(self.user["sub"])

    def with_tokens(
        self,
        *,
        access_token: str,
        expires_at: int,
        refresh_token: Optional[str] = None,
        id_token: Optional[str] = None,
    ) -> Session:
        return replace(
            self,
            access_token=access_token,
            expires_at=expires_at,
            refresh_token=refresh_token or self.refresh_token,
            id_token=id_token or self.id_token,
        )

    def to_dict(self) -> dict[str, Any]:
        """The wire form, field-for-field the same as ``@ssojet/server-js``."""
        data: dict[str, Any] = {
            "user": dict(self.user),
            "accessToken": self.access_token,
            "idToken": self.id_token,
            "expiresAt": self.expires_at,
        }
        if self.refresh_token is not None:
            data["refreshToken"] = self.refresh_token
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Session:
        user = data.get("user")
        access = data.get("accessToken")
        id_token = data.get("idToken")
        expires = data.get("expiresAt")
        refresh = data.get("refreshToken")
        if (
            not isinstance(user, dict)
            or not isinstance(user.get("sub"), str)
            or not isinstance(access, str)
            or not isinstance(id_token, str)
            or not isinstance(expires, (int, float))
            or isinstance(expires, bool)
            or (refresh is not None and not isinstance(refresh, str))
        ):
            raise SessionError("Session payload is malformed")
        return cls(
            user=user,
            access_token=access,
            id_token=id_token,
            expires_at=int(expires),
            refresh_token=refresh,
        )


def seal_session(session: Session, secrets: Sequence[str], ttl_seconds: int) -> str:
    """Encrypts with the FIRST secret. To rotate keys, prepend the new one."""
    if not secrets:
        raise SessionError("No session secret configured")
    return seal(session.to_dict(), secrets[0], ttl_seconds)


def unseal_session(value: str, secrets: Sequence[str]) -> Session:
    """Tries every secret in order, so sessions survive a key rotation."""
    if not secrets:
        raise SessionError("No session secret configured")
    try:
        payload = unseal(value, secrets)
    except ValueError as exc:
        raise SessionError(
            "Session could not be decrypted; it may be expired, tampered with, or sealed under a retired key"
        ) from exc
    return Session.from_dict(payload)


def chunk_value(value: str, max_size: int = MAX_COOKIE_BYTES) -> list[str]:
    """Splits an oversized (ASCII) cookie value into browser-safe pieces."""
    if len(value) <= max_size:
        return [value]
    return [value[i : i + max_size] for i in range(0, len(value), max_size)]


def join_chunks(chunks: Sequence[str]) -> str:
    """Inverse of :func:`chunk_value`; chunks must be in order."""
    return "".join(chunks)
