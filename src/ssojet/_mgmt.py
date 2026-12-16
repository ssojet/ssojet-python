"""I/O-free Management API plumbing shared by the sync and async clients."""

from __future__ import annotations

import email.utils
import json
import random
import re
import time
from collections.abc import Iterable, Mapping, Sequence
from datetime import date, datetime, timezone
from typing import Any, Optional, Union
from urllib.parse import quote, urlsplit

import httpx

from .errors import (
    AuthenticationError,
    BadRequestError,
    ConfigError,
    ConflictError,
    ManagementApiError,
    NotFoundError,
    PermissionDeniedError,
    RateLimitError,
    ServerError,
)

DEFAULT_API_URL = "https://api.ssojet.com/api/v1"
DEFAULT_TIMEOUT = 15.0
DEFAULT_MAX_RETRIES = 2
TOKEN_REFRESH_MARGIN = 60
"""Renew the cached management token this many seconds before it expires."""
MAX_RETRY_AFTER = 60.0
"""A Retry-After longer than this is not waited out: the error is raised."""
BACKOFF_BASE = 0.5
BACKOFF_CAP = 8.0

RATE_LIMIT_ERROR_CODE = 1030
"""SSOJet answers some rate limits with 401 and this error code instead of 429."""
TOKEN_ERROR_CODES = frozenset({1003, 1028})
"""Error codes meaning the management token itself is invalid or expired."""
RETRYABLE_STATUSES = frozenset({429, 500, 502, 503, 504})
IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "PUT", "DELETE"})
TENANT_ADMIN_ROLES = frozenset({"owner", "admin", "sys_owner", "sys_admin"})
ACTIVE_MEMBER_STATUSES = frozenset({"active", "verified"})

QueryValue = Union[str, int, bool, datetime, date, Sequence[str], None]
QueryPairs = list[tuple[str, Union[str, int, float, bool, None]]]


def normalize_api_url(api_url: str) -> str:
    value = api_url.strip().rstrip("/")
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ConfigError("api_url must be an absolute https URL")
    local = (parts.hostname or "") in ("localhost", "127.0.0.1", "::1")
    if parts.scheme != "https" and not local:
        raise ConfigError("api_url must use https")
    if parts.query or parts.fragment:
        raise ConfigError("api_url must not contain a query or fragment")
    return value


def segment(value: str, name: str) -> str:
    """One percent-encoded path segment. ``/``, ``?``, ``#`` and ``..`` cannot escape it."""
    if not isinstance(value, str) or value.strip() == "":
        raise ConfigError(f"{name} must be a non-empty string")
    if value in (".", ".."):
        raise ConfigError(f"{name} is not a valid identifier")
    return quote(value, safe="")


def path(template: str, **params: str) -> str:
    """Fills ``{name}`` placeholders in ``template`` with encoded segments."""
    return template.format(**{k: segment(v, k) for k, v in params.items()})


def ids(values: Iterable[str], name: str) -> list[str]:
    if isinstance(values, str):
        raise ConfigError(f"{name} must be a list of IDs, not a single string")
    out = list(values)
    if not out:
        raise ConfigError(f"{name} must not be empty")
    for value in out:
        if not isinstance(value, str) or value.strip() == "":
            raise ConfigError(f"{name} must contain only non-empty strings")
    return out


def _query_scalar(value: Union[str, int, bool, datetime, date]) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ConfigError("datetime query values must be timezone-aware")
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(value, date):
        return value.isoformat()
    return str(value)


def build_query(client_id: Optional[str], params: Mapping[str, QueryValue]) -> QueryPairs:
    """Query pairs; ``None`` and ``""`` are dropped, sequences become repeated keys."""
    pairs: QueryPairs = []
    if client_id is not None:
        # Selects the project environment; must match the token's client.
        pairs.append(("client_id", client_id))
    for key, value in params.items():
        if value is None or value == "":
            continue
        if isinstance(value, (list, tuple)):
            pairs.extend((key, _query_scalar(v)) for v in value if v is not None and v != "")
        else:
            pairs.append((key, _query_scalar(value)))  # type: ignore[arg-type]
    return pairs


def compact(body: Mapping[str, Any]) -> dict[str, Any]:
    """Drops ``None`` members so unset optional arguments are not sent."""
    return {k: v for k, v in body.items() if v is not None}


def read_body(response: httpx.Response) -> Any:
    text = response.text
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return text


def _error_code(data: Any) -> Optional[int]:
    if not isinstance(data, Mapping):
        return None
    for key in ("error_code", "error"):
        value = data.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
        if isinstance(value, str) and value.isdigit():
            return int(value)
    return None


def is_rate_limited(status: int, data: Any) -> bool:
    return status == 429 or _error_code(data) == RATE_LIMIT_ERROR_CODE


def is_token_rejected(status: int, data: Any) -> bool:
    return status == 401 and _error_code(data) in TOKEN_ERROR_CODES


def should_retry_status(method: str, status: int, data: Any) -> bool:
    """429 (and SSOJet's 401/1030) are retried for every method, as the request
    was refused before it ran; 5xx only for idempotent methods."""
    if is_rate_limited(status, data):
        return True
    return status in RETRYABLE_STATUSES and method in IDEMPOTENT_METHODS


def should_retry_transport(method: str, exc: httpx.TransportError) -> bool:
    """A connection that never opened is always safe to retry; anything that
    may have reached the server only for idempotent methods."""
    if isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)):
        return True
    return method in IDEMPOTENT_METHODS


def parse_retry_after(value: Optional[str], *, now: Optional[float] = None) -> Optional[float]:
    if value is None:
        return None
    value = value.strip()
    if re.fullmatch(r"\d+(\.\d+)?", value):
        return float(value)
    try:
        when: Optional[datetime] = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when is None:  # pragma: no cover - Python 3.9 returns None for bad input
        return None
    current = time.time() if now is None else now
    return max(0.0, when.timestamp() - current)


def backoff_delay(attempt: int, *, base: float = BACKOFF_BASE, cap: float = BACKOFF_CAP) -> float:
    """Exponential backoff with jitter: a random delay in [d/2, d], d = base * 2**attempt."""
    ceiling = min(cap, base * (2.0**attempt))
    return ceiling / 2 + random.uniform(0, ceiling / 2)  # noqa: S311 - jitter, not crypto


def to_error(
    status: int,
    data: Any,
    fallback: str,
    request_id: Optional[str] = None,
    retry_after: Optional[float] = None,
) -> ManagementApiError:
    """Maps an error response to a typed exception. Uses only fields SSOJet
    returns, never request data, so secrets cannot leak into the message."""
    error_code = _error_code(data)
    code = "api_error"
    message = fallback
    if isinstance(data, Mapping):
        err = data.get("error")
        desc = data.get("error_description") or data.get("message")
        for candidate in (err, data.get("error_code")):
            if isinstance(candidate, str) and candidate and not candidate.isdigit():
                code = candidate
                break
        if isinstance(desc, str) and desc:
            message = desc
        elif isinstance(err, str) and err and not err.isdigit():
            message = err
    elif isinstance(data, str) and data.strip():
        message = data.strip()[:500]

    cls: type[ManagementApiError] = ManagementApiError
    if is_rate_limited(status, data):
        cls, code = RateLimitError, "rate_limited"
    elif status in (400, 422):
        cls = BadRequestError
    elif status == 401:
        cls = AuthenticationError
    elif status == 403:
        cls = PermissionDeniedError
    elif status == 404:
        cls = NotFoundError
    elif status == 409:
        cls = ConflictError
        # The last-owner refusal is a 409 with a plain-text body.
        if isinstance(data, str) and "last owner" in data.lower():
            code = "last_owner"
    elif status >= 500:
        cls = ServerError
    return cls(
        message,
        status=status,
        code=code,
        error_code=error_code,
        request_id=request_id,
        retry_after=retry_after,
    )


def request_id_of(response: httpx.Response) -> Optional[str]:
    value = response.headers.get("x-request-id") or response.headers.get("cf-ray")
    return str(value) if value else None


def expect_object(data: Any, what: str) -> Mapping[str, Any]:
    if isinstance(data, Mapping):
        return data
    raise ManagementApiError(
        f"Unexpected response from SSOJet for {what}", status=200, code="unexpected_response"
    )


def list_of(data: Any, *keys: str) -> list[Mapping[str, Any]]:
    """Items under the first present key, or the body itself when it is a list."""
    if isinstance(data, list):
        return [x for x in data if isinstance(x, Mapping)]
    if isinstance(data, Mapping):
        for key in keys:
            value = data.get(key)
            if isinstance(value, list):
                return [x for x in value if isinstance(x, Mapping)]
    return []


def next_cursor(data: Any) -> Optional[str]:
    if isinstance(data, Mapping):
        value = data.get("next_cursor")
        if isinstance(value, str) and value:
            return value
    return None


def check_limit(limit: Optional[int], maximum: int) -> Optional[int]:
    if limit is None:
        return None
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= maximum:
        raise ConfigError(f"limit must be an integer between 1 and {maximum}")
    return limit


def check_deleted(data: Any, what: str) -> None:
    """Some SSOJet endpoints have answered 200 having done nothing; an explicit
    ``false`` acknowledgement is treated as a failure rather than success."""
    if isinstance(data, Mapping):
        for key in ("is_deleted", "is_added", "is_updated", "success"):
            if data.get(key) is False:
                raise ManagementApiError(
                    f"SSOJet reported that {what} did not take effect",
                    status=200,
                    code="not_applied",
                )


_DURATION = re.compile(r"^[1-9][0-9]*[a-z]+$")


def check_duration(duration: str) -> str:
    if not _DURATION.match(duration):
        raise ConfigError('duration must look like "30m", "1h", "24h" or "7d"')
    return duration
