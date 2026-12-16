"""``SSOJetMiddleware``: exposes ``request.ssojet_session`` and persists
sessions refreshed by :func:`ssojet.django.get_access_token`."""

from __future__ import annotations

from typing import Callable, Optional

from django.http import HttpRequest, HttpResponse
from django.utils.functional import SimpleLazyObject

from .. import _web
from ..session import Session
from .helpers import apply_cookies, get_client, get_session


class SSOJetMiddleware:
    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        def load() -> Optional[Session]:
            return get_session(request)

        request.ssojet_session = SimpleLazyObject(load)  # type: ignore[attr-defined]
        response = self.get_response(request)
        pending = getattr(request, "_ssojet_pending", None)
        if isinstance(pending, Session):
            client = get_client()
            ops = _web.write_session_ops(
                client.seal_session(pending), request.COOKIES, client.config.session_ttl
            )
            apply_cookies(response, ops)
        return response
