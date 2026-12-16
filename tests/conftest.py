from __future__ import annotations

import asyncio
import inspect
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Union

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).parent))

import ssojet._async.management as async_mgmt
import ssojet._sync.management as sync_mgmt
from mock_api import API, M2M_ID, M2M_SECRET, MockApi
from mock_idp import APP_BASE_URL, CLIENT_ID, CLIENT_SECRET, DOMAIN, SESSION_SECRET, MockIdP
from ssojet import AsyncManagementClient, AsyncSSOJetClient, ManagementClient, SSOJetClient

AnyClient = Union[SSOJetClient, AsyncSSOJetClient]
Client = Union[ManagementClient, AsyncManagementClient]


def resolve(value: Any) -> Any:
    """Runs ``value`` to completion if it is awaitable, so one test body can
    drive both the sync and the async client."""
    if inspect.isawaitable(value):

        async def wait() -> Any:
            return await value

        return asyncio.run(wait())
    return value


def collect(iterator: Any) -> list[Any]:
    if hasattr(iterator, "__aiter__"):

        async def gather() -> list[Any]:
            return [item async for item in iterator]

        return asyncio.run(gather())
    return list(iterator)


def client_kwargs(**overrides: Any) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "domain": DOMAIN,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "app_base_url": APP_BASE_URL,
        "session_secrets": [SESSION_SECRET],
    }
    kwargs.update(overrides)
    return kwargs


def make_client(kind: str, idp: MockIdP, **overrides: Any) -> AnyClient:
    if kind == "sync":
        return SSOJetClient(http_client=httpx.Client(transport=idp.transport), **client_kwargs(**overrides))
    return AsyncSSOJetClient(
        http_client=httpx.AsyncClient(transport=idp.transport), **client_kwargs(**overrides)
    )


@pytest.fixture
def idp() -> MockIdP:
    return MockIdP()


@pytest.fixture(params=["sync", "async"])
def kind(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture
def oidc(kind: str, idp: MockIdP) -> AnyClient:
    return make_client(kind, idp)


@pytest.fixture
def api() -> MockApi:
    return MockApi()


@pytest.fixture
def delays(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    recorded: list[float] = []

    async def fake_asleep(seconds: float) -> None:
        recorded.append(seconds)

    monkeypatch.setattr(sync_mgmt, "sleep", recorded.append)
    monkeypatch.setattr(async_mgmt, "asleep", fake_asleep)
    return recorded


@pytest.fixture
def mgmt(kind: str, api: MockApi, delays: list[float]) -> Iterator[Client]:
    if kind == "sync":
        yield ManagementClient(
            M2M_ID, M2M_SECRET, api_url=API, http_client=httpx.Client(transport=api.transport)
        )
    else:
        yield AsyncManagementClient(
            M2M_ID, M2M_SECRET, api_url=API, http_client=httpx.AsyncClient(transport=api.transport)
        )
