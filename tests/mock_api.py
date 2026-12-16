"""An in-process stand-in for the SSOJet Management API."""

from __future__ import annotations

import json
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, Union
from urllib.parse import parse_qsl

import httpx

API = "https://api.ssojet.test/api/v1"
M2M_ID = "m2m_client_id"
M2M_SECRET = "m2m_client_secret_do_not_leak"

Reply = Union[httpx.Response, Callable[[httpx.Request], httpx.Response]]


@dataclass
class Call:
    method: str
    raw_path: str
    """The path exactly as sent, percent-encoding intact, without the /api/v1 prefix."""
    query: list[tuple[str, str]]
    body: Any
    headers: httpx.Headers

    @property
    def params(self) -> dict[str, str]:
        return dict(self.query)


@dataclass
class MockApi:
    routes: dict[tuple[str, str], deque[Reply]] = field(default_factory=dict)
    calls: list[Call] = field(default_factory=list)
    token_requests: list[Any] = field(default_factory=list)
    token_replies: deque[Reply] = field(default_factory=deque)
    token_counter: int = 0
    expires_in: int = 3600

    def on(self, method: str, raw_path: str, *replies: Reply) -> MockApi:
        self.routes.setdefault((method, raw_path), deque()).extend(replies)
        return self

    def json(self, method: str, raw_path: str, body: Any, status: int = 200) -> MockApi:
        return self.on(method, raw_path, httpx.Response(status, json=body))

    @property
    def api_calls(self) -> list[Call]:
        return self.calls

    @property
    def last(self) -> Call:
        return self.calls[-1]

    def handle(self, request: httpx.Request) -> httpx.Response:
        raw = request.url.raw_path.decode()
        path, _, qs = raw.partition("?")
        assert path.startswith("/api/v1"), path
        path = path[len("/api/v1") :]
        if path == "/oauth2/token":
            self.token_requests.append(json.loads(request.content))
            if self.token_replies:
                return self._reply(self.token_replies.popleft(), request)
            self.token_counter += 1
            return httpx.Response(
                200,
                json={"access_token": f"mgmt_token_{self.token_counter}", "expires_in": self.expires_in},
            )
        body: Any = None
        if request.content:
            ctype = request.headers.get("content-type", "")
            body = (
                dict(parse_qsl(request.content.decode())) if "form" in ctype else json.loads(request.content)
            )
        call = Call(request.method, path, parse_qsl(qs, keep_blank_values=True), body, request.headers)
        self.calls.append(call)
        queue = self.routes.get((request.method, path))
        if not queue:
            return httpx.Response(
                404, json={"error": "not_found", "error_description": f"no mock for {path}"}
            )
        reply = queue[0] if len(queue) == 1 else queue.popleft()
        return self._reply(reply, request)

    @staticmethod
    def _reply(reply: Reply, request: httpx.Request) -> httpx.Response:
        return reply(request) if callable(reply) else reply

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)


def bearer(call: Call) -> Optional[str]:
    value = call.headers.get("authorization")
    return value[len("Bearer ") :] if value and value.startswith("Bearer ") else None
