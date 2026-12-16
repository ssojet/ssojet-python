"""The login transaction: state, nonce and PKCE verifier for one login attempt."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Optional

from ._crypto import pkce_challenge, random_string, seal, unseal
from .errors import SessionError

__all__ = [
    "TRANSACTION_TTL",
    "Transaction",
    "create_transaction",
    "sanitize_return_to",
    "seal_transaction",
    "unseal_transaction",
]

TRANSACTION_TTL = 600
"""A login attempt is short-lived; 10 minutes is ample for any real login."""

_SAFE_PATH_START = re.compile(r"^/[^/\\]")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True)
class Transaction:
    state: str = field(repr=False)
    """CSRF defence: echoed by the IdP, compared on callback."""
    nonce: str = field(repr=False)
    """Replay defence: embedded in the ID token, compared after verification."""
    code_verifier: str = field(repr=False)
    """PKCE secret, kept locally and sent only in the code exchange."""
    return_to: str
    """Same-origin path to send the user to after login."""

    @property
    def code_challenge(self) -> str:
        return pkce_challenge(self.code_verifier)


def sanitize_return_to(return_to: Optional[str]) -> str:
    """Confines a redirect target to a same-origin absolute path.

    Anything that could leave the app's origin (absolute URLs, ``//host``,
    ``/\\host``) or that contains control characters collapses to ``/``.
    """
    if not isinstance(return_to, str) or return_to == "/":
        return "/"
    if not _SAFE_PATH_START.match(return_to):
        return "/"
    if _CONTROL_CHARS.search(return_to):
        return "/"
    return return_to


def create_transaction(return_to: Optional[str] = "/") -> Transaction:
    return Transaction(
        state=random_string(),
        nonce=random_string(),
        code_verifier=random_string(),
        return_to=sanitize_return_to(return_to),
    )


def seal_transaction(tx: Transaction, secrets: Sequence[str]) -> str:
    """Encrypts with the first secret. The challenge is recomputed, so not stored."""
    if not secrets:
        raise SessionError("No session secret configured")
    return seal(
        {
            "state": tx.state,
            "nonce": tx.nonce,
            "codeVerifier": tx.code_verifier,
            "returnTo": tx.return_to,
        },
        secrets[0],
        TRANSACTION_TTL,
    )


def unseal_transaction(value: str, secrets: Sequence[str]) -> Transaction:
    try:
        payload = unseal(value, secrets)
    except ValueError as exc:
        raise SessionError("Login transaction could not be decrypted; it may have expired") from exc
    fields = ("state", "nonce", "codeVerifier", "returnTo")
    if not all(isinstance(payload.get(k), str) and payload[k] for k in fields):
        raise SessionError("Login transaction is incomplete")
    return Transaction(
        state=payload["state"],
        nonce=payload["nonce"],
        code_verifier=payload["codeVerifier"],
        return_to=sanitize_return_to(payload["returnTo"]),
    )
