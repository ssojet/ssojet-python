"""Small cryptographic helpers: random values, PKCE, and sealed (encrypted) values.

Sealed values are compact JWE tokens using direct encryption with AES-256-GCM
(``{"alg":"dir","enc":"A256GCM"}``), the key being SHA-256 of the configured
secret. That is the exact format ``@ssojet/server-js`` produces, so a session
sealed by one SDK opens in the other when both share the secret.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import secrets
import time
from collections.abc import Mapping, Sequence
from typing import Any, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_B64URL = re.compile(r"^[A-Za-z0-9_-]*$")
_ALLOWED_HEADER = {"alg": "dir", "enc": "A256GCM"}
_HEADER_B64 = (
    base64.urlsafe_b64encode(json.dumps(_ALLOWED_HEADER, separators=(",", ":")).encode())
    .rstrip(b"=")
    .decode("ascii")
)


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    """Strict base64url decoding: no padding, no characters outside the alphabet."""
    if not _B64URL.match(value) or len(value) % 4 == 1:
        raise ValueError("invalid base64url")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except binascii.Error as exc:  # pragma: no cover - the regex rejects these first
        raise ValueError("invalid base64url") from exc


def random_string(byte_length: int = 32) -> str:
    """Cryptographically random, URL-safe string. 32 bytes encode to 43 characters."""
    return b64url_encode(secrets.token_bytes(byte_length))


def pkce_challenge(verifier: str) -> str:
    """The PKCE ``S256`` code challenge for ``verifier`` (RFC 7636 section 4.2)."""
    return b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())


def derive_key(secret: str) -> bytes:
    """32-byte AES key from a high-entropy secret.

    SHA-256 suffices: the input is a random server-side secret, not a password,
    so a slow KDF would add cost without adding security. Matches server-js.
    """
    return hashlib.sha256(secret.encode("utf-8")).digest()


def seal(payload: Mapping[str, Any], secret: str, ttl_seconds: int, *, now: Optional[int] = None) -> str:
    """Encrypts ``payload`` (plus ``iat``/``exp``) under ``secret``."""
    issued = int(time.time()) if now is None else now
    body = dict(payload)
    body["iat"] = issued
    body["exp"] = issued + ttl_seconds
    plaintext = json.dumps(body, separators=(",", ":")).encode("utf-8")
    iv = os.urandom(12)
    sealed = AESGCM(derive_key(secret)).encrypt(iv, plaintext, _HEADER_B64.encode("ascii"))
    ciphertext, tag = sealed[:-16], sealed[-16:]
    return ".".join([_HEADER_B64, "", b64url_encode(iv), b64url_encode(ciphertext), b64url_encode(tag)])


def unseal(token: str, secrets_: Sequence[str], *, now: Optional[int] = None) -> dict[str, Any]:
    """Decrypts a value from :func:`seal`, trying every secret in order.

    Raises ``ValueError`` when no secret opens it, it was tampered with, its
    header is anything but ``dir``/``A256GCM``, or it has expired.
    """
    parts = token.split(".")
    if len(parts) != 5 or parts[1] != "":
        raise ValueError("malformed sealed value")
    header_b64, _, iv_b64, ct_b64, tag_b64 = parts
    try:
        header = json.loads(b64url_decode(header_b64))
        iv = b64url_decode(iv_b64)
        ciphertext = b64url_decode(ct_b64)
        tag = b64url_decode(tag_b64)
    except ValueError as exc:
        raise ValueError("malformed sealed value") from exc
    # Only the one algorithm pair is ever accepted; "zip" or any other member is refused.
    if header != _ALLOWED_HEADER or len(iv) != 12 or len(tag) != 16:
        raise ValueError("unsupported sealed value header")

    aad = header_b64.encode("ascii")
    for secret in secrets_:
        try:
            plaintext = AESGCM(derive_key(secret)).decrypt(iv, ciphertext + tag, aad)
        except InvalidTag:
            continue
        payload = json.loads(plaintext)
        if not isinstance(payload, dict):
            raise ValueError("sealed payload is not an object")
        current = int(time.time()) if now is None else now
        exp = payload.get("exp")
        if not isinstance(exp, (int, float)) or isinstance(exp, bool) or exp <= current:
            raise ValueError("sealed value has expired")
        return payload
    raise ValueError("no configured secret opens this sealed value")
