"""Retries, backoff, Retry-After and error mapping."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.utils import format_datetime

import httpx
import pytest

from conftest import Client, resolve
from mock_api import M2M_SECRET, MockApi
from ssojet import (
    AuthenticationError,
    BadRequestError,
    ManagementApiError,
    NetworkError,
    PermissionDeniedError,
    RateLimitError,
    ServerError,
)
from ssojet import _mgmt as m
from test_management import USER, user_json


def test_get_is_retried_on_5xx_then_succeeds(mgmt: Client, api: MockApi, delays: list[float]) -> None:
    api.on(
        "GET",
        f"/users/{USER}",
        httpx.Response(503),
        httpx.Response(502),
        httpx.Response(200, json=user_json()),
    )
    assert resolve(mgmt.users.get(USER)).id == USER
    assert len(api.calls) == 3
    assert len(delays) == 2
    assert 0.25 <= delays[0] <= 0.5
    assert 0.5 <= delays[1] <= 1.0


def test_retries_are_bounded(mgmt: Client, api: MockApi, delays: list[float]) -> None:
    api.json("GET", f"/users/{USER}", {"error": "boom"}, status=500)
    with pytest.raises(ServerError) as info:
        resolve(mgmt.users.get(USER))
    assert info.value.status == 500
    assert len(api.calls) == 3  # 1 + max_retries (2)
    assert len(delays) == 2


def test_post_is_not_retried_on_5xx(mgmt: Client, api: MockApi, delays: list[float]) -> None:
    api.json("POST", "/users", {"error": "boom"}, status=500)
    with pytest.raises(ServerError):
        resolve(mgmt.users.create(email="a@b.test"))
    assert len(api.calls) == 1
    assert delays == []


def test_429_honours_retry_after_for_any_method(mgmt: Client, api: MockApi, delays: list[float]) -> None:
    api.on(
        "POST",
        "/users",
        httpx.Response(429, headers={"Retry-After": "7"}),
        httpx.Response(201, json=user_json()),
    )
    resolve(mgmt.users.create(email="a@b.test"))
    assert delays == [7.0]
    assert len(api.calls) == 2


def test_retry_after_http_date(mgmt: Client, api: MockApi, delays: list[float]) -> None:
    when = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=30), usegmt=True)
    api.on(
        "GET",
        f"/users/{USER}",
        httpx.Response(429, headers={"Retry-After": when}),
        httpx.Response(200, json=user_json()),
    )
    resolve(mgmt.users.get(USER))
    assert 25 <= delays[0] <= 31


def test_long_retry_after_is_not_waited(mgmt: Client, api: MockApi, delays: list[float]) -> None:
    api.on(
        "GET",
        f"/users/{USER}",
        httpx.Response(429, headers={"Retry-After": "3600"}, json={"error": "slow down"}),
    )
    with pytest.raises(RateLimitError) as info:
        resolve(mgmt.users.get(USER))
    assert info.value.retry_after == 3600
    assert info.value.code == "rate_limited"
    assert delays == []


def test_ssojet_401_rate_limit_code_is_retried(mgmt: Client, api: MockApi, delays: list[float]) -> None:
    api.json("GET", f"/users/{USER}", {"error": "too_many_requests", "error_code": 1030}, status=401)
    with pytest.raises(RateLimitError) as info:
        resolve(mgmt.users.get(USER))
    assert info.value.status == 401
    assert info.value.error_code == 1030
    assert len(api.calls) == 3


def test_connect_error_is_retried_even_for_post(kind: str, delays: list[float]) -> None:
    from mock_api import API, M2M_ID
    from ssojet import AsyncManagementClient, ManagementClient

    api = MockApi()
    failures = {"left": 1}

    def flaky(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/users") and failures["left"]:
            failures["left"] -= 1
            raise httpx.ConnectError("connection refused")
        return api.handle(request)

    api.json("POST", "/users", user_json(), status=201)
    transport = httpx.MockTransport(flaky)
    client: Client = (
        ManagementClient(M2M_ID, M2M_SECRET, api_url=API, http_client=httpx.Client(transport=transport))
        if kind == "sync"
        else AsyncManagementClient(
            M2M_ID, M2M_SECRET, api_url=API, http_client=httpx.AsyncClient(transport=transport)
        )
    )
    assert resolve(client.users.create(email="a@b.test")).id == USER
    assert len(delays) == 1


def test_read_timeout_on_post_is_not_retried(kind: str, delays: list[float]) -> None:
    from mock_api import API, M2M_ID
    from ssojet import AsyncManagementClient, ManagementClient

    api = MockApi()

    def timeout(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/users"):
            raise httpx.ReadTimeout("slow")
        return api.handle(request)

    transport = httpx.MockTransport(timeout)
    client: Client = (
        ManagementClient(
            M2M_ID, M2M_SECRET, api_url=API, http_client=httpx.Client(transport=transport), max_retries=3
        )
        if kind == "sync"
        else AsyncManagementClient(
            M2M_ID, M2M_SECRET, api_url=API, http_client=httpx.AsyncClient(transport=transport), max_retries=3
        )
    )
    with pytest.raises(NetworkError) as info:
        resolve(client.users.create(email="a@b.test"))
    assert info.value.status == 0
    assert info.value.code == "network_error"
    assert "api.ssojet.test" in str(info.value)
    assert M2M_SECRET not in str(info.value)
    assert delays == []
    # A GET is idempotent: it is retried up to max_retries.
    with pytest.raises(NetworkError):
        resolve(client.users.list())
    assert len(delays) == 3


@pytest.mark.parametrize(
    ("status", "cls"),
    [
        (400, BadRequestError),
        (422, BadRequestError),
        (401, AuthenticationError),
        (403, PermissionDeniedError),
    ],
)
def test_error_mapping(mgmt: Client, api: MockApi, status: int, cls: type[ManagementApiError]) -> None:
    api.json(
        "GET",
        f"/users/{USER}",
        {"error": 800, "error_code": "malformed_request", "error_description": "bad limit"},
        status=status,
    )
    with pytest.raises(cls) as info:
        resolve(mgmt.users.get(USER))
    assert info.value.code == "malformed_request"
    assert info.value.message == "bad limit"
    assert info.value.error_code == 800


def test_plain_text_and_empty_errors(mgmt: Client, api: MockApi) -> None:
    api.on(
        "GET", f"/users/{USER}", httpx.Response(418, text="I'm a teapot", headers={"x-request-id": "req_1"})
    )
    with pytest.raises(ManagementApiError) as info:
        resolve(mgmt.users.get(USER))
    assert info.value.message == "I'm a teapot"
    assert info.value.request_id == "req_1"
    api.routes.clear()
    api.on("GET", f"/users/{USER}", httpx.Response(418))
    with pytest.raises(ManagementApiError, match="failed with HTTP 418"):
        resolve(mgmt.users.get(USER))


def test_backoff_and_retry_after_helpers() -> None:
    for attempt in range(10):
        delay = m.backoff_delay(attempt)
        assert 0 < delay <= m.BACKOFF_CAP
    assert m.parse_retry_after(None) is None
    assert m.parse_retry_after("1.5") == 1.5
    assert m.parse_retry_after("garbage") is None
    assert m.parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT") == 0.0
