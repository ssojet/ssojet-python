"""Login, callback and logout views."""

from __future__ import annotations

import logging

from django.core.exceptions import PermissionDenied
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_POST

from .. import _web
from ..errors import SSOJetError
from .helpers import apply_cookies, get_client, get_session

logger = logging.getLogger("ssojet.django")


@never_cache
@require_GET
def login(request: HttpRequest) -> HttpResponse:
    start = get_client().start_login(
        return_to=request.GET.get(_web.RETURN_TO_PARAM, "/"),
        authorization_params=_web.login_params(request.GET),
    )
    response = HttpResponseRedirect(start.authorization_url)
    return apply_cookies(response, [_web.set_transaction_op(start.transaction_cookie)])


@never_cache
@require_GET
def callback(request: HttpRequest) -> HttpResponse:
    client = get_client()
    q = request.GET
    try:
        result = client.handle_callback(
            code=q.get("code"),
            state=q.get("state"),
            transaction_cookie=request.COOKIES.get(_web.TX_COOKIE),
            error=q.get("error"),
            error_description=q.get("error_description"),
            iss=q.get("iss"),
        )
    except SSOJetError as exc:
        # Never reflect the query string: error text is attacker-controlled.
        logger.warning("SSOJet login failed: %s", exc.code)
        failed = HttpResponse("Sign-in failed. Please try again.", status=400, content_type="text/plain")
        return apply_cookies(failed, [_web.clear_transaction_op()])
    response = HttpResponseRedirect(result.return_to)
    ops = [_web.clear_transaction_op()]
    ops += _web.write_session_ops(result.session_cookie, request.COOKIES, client.config.session_ttl)
    return apply_cookies(response, ops)


@never_cache
@require_POST
def logout(request: HttpRequest) -> HttpResponse:
    """POST only. Django's CsrfViewMiddleware checks the CSRF token; the
    same-origin check below also protects projects that removed it."""
    client = get_client()
    if not _web.is_same_origin_request(
        request.headers.get("Origin"), request.headers.get("Referer"), client.config.app_origin
    ):
        raise PermissionDenied("Cross-origin logout refused")
    session = get_session(request)
    return_to = request.POST.get(_web.RETURN_TO_PARAM) or request.GET.get(_web.RETURN_TO_PARAM) or "/"
    result = client.logout(return_to=return_to, id_token=session.id_token if session else None)
    response = HttpResponseRedirect(result.redirect_to, status=303)
    return apply_cookies(response, _web.clear_session_ops(request.COOKIES))
