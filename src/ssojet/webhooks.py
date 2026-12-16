"""Verification of SSOJet webhook deliveries (Standard Webhooks format)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from collections.abc import Mapping
from typing import Any, Optional, Union

from .errors import WebhookVerificationError

__all__ = ["DEFAULT_TOLERANCE", "sign_webhook", "verify_webhook"]

DEFAULT_TOLERANCE = 300
"""Seconds a delivery's timestamp may differ from the current time, either way."""

_MAX_HEADER_LENGTH = 8192


def _header(headers: Mapping[str, str], name: str) -> str:
    for key, value in headers.items():
        if isinstance(key, str) and key.lower() == name:
            if not isinstance(value, str) or value == "":
                break
            if len(value) > _MAX_HEADER_LENGTH:
                raise WebhookVerificationError(f"The {name} header is too long", code="invalid_header")
            return value
    raise WebhookVerificationError(f"Missing the {name} header", code="missing_header")


def sign_webhook(secret: str, webhook_id: str, timestamp: Union[int, str], payload: Union[bytes, str]) -> str:
    """The ``v1,<signature>`` value SSOJet sends for this delivery.

    Useful in tests of your own webhook handler. The key is the UTF-8 bytes of
    the secret exactly as SSOJet shows it (it is not base64-decoded).
    """
    body = payload.encode("utf-8") if isinstance(payload, str) else payload
    signed = f"{webhook_id}.{timestamp}.".encode() + body
    digest = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).digest()
    return "v1," + base64.b64encode(digest).decode("ascii")


def verify_webhook(
    payload: Union[bytes, str],
    headers: Mapping[str, str],
    secret: str,
    tolerance: int = DEFAULT_TOLERANCE,
    now: Optional[int] = None,
) -> dict[str, Any]:
    """Verifies a webhook delivery and returns its decoded JSON body.

    ``payload`` must be the raw request body exactly as received: verify
    before parsing, never a re-serialised object. ``headers`` is the request's
    header mapping (names are matched case-insensitively).

    The signature is HMAC-SHA256 over ``{webhook-id}.{webhook-timestamp}.{body}``,
    keyed by the UTF-8 bytes of ``secret``, sent base64-encoded in
    ``webhook-signature`` as space-separated ``v1,<signature>`` entries; any
    ``v1`` entry may match and other versions are ignored. Deliveries whose
    timestamp is more than ``tolerance`` seconds in the past or future are
    rejected, which bounds replay. The legacy ``ssojet-signature`` header is
    not accepted. To reject replays within the window, record ``webhook-id``.

    Raises :class:`~ssojet.errors.WebhookVerificationError` on any failure.
    """
    if not isinstance(secret, str) or secret == "":
        raise WebhookVerificationError("A webhook secret is required", code="missing_secret")
    if isinstance(payload, str):
        body = payload.encode("utf-8")
    elif isinstance(payload, (bytes, bytearray)):
        body = bytes(payload)
    else:
        raise WebhookVerificationError("payload must be the raw body as bytes or str", code="invalid_payload")
    if isinstance(tolerance, bool) or not isinstance(tolerance, int) or tolerance < 0:
        raise WebhookVerificationError("tolerance must be a non-negative integer", code="invalid_tolerance")

    webhook_id = _header(headers, "webhook-id")
    timestamp_raw = _header(headers, "webhook-timestamp")
    signatures = _header(headers, "webhook-signature")

    if not timestamp_raw.isascii() or not timestamp_raw.isdigit() or len(timestamp_raw) > 12:
        raise WebhookVerificationError("The webhook-timestamp header is invalid", code="invalid_timestamp")
    timestamp = int(timestamp_raw)
    current = int(time.time()) if now is None else int(now)
    if timestamp < current - tolerance:
        raise WebhookVerificationError("The webhook timestamp is too old", code="timestamp_too_old")
    if timestamp > current + tolerance:
        raise WebhookVerificationError(
            "The webhook timestamp is too far in the future", code="timestamp_in_future"
        )

    expected = sign_webhook(secret, webhook_id, timestamp_raw, body)[3:].encode("ascii")
    matched = False
    for entry in signatures.split(" "):
        version, sep, value = entry.partition(",")
        if sep != "," or version != "v1" or value == "":
            continue
        # Compared as bytes in constant time; checked against every v1 entry.
        if hmac.compare_digest(value.encode("utf-8", "replace"), expected):
            matched = True
    if not matched:
        raise WebhookVerificationError("No webhook signature matched", code="invalid_signature")

    try:
        data = json.loads(body)
    except ValueError as exc:
        raise WebhookVerificationError("The webhook body is not valid JSON", code="invalid_payload") from exc
    if not isinstance(data, dict):
        raise WebhookVerificationError("The webhook body is not a JSON object", code="invalid_payload")
    return data
