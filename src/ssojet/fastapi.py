"""FastAPI / Starlette integration: ``pip install "ssojet[fastapi]"``.

.. code-block:: python

    from fastapi import Depends, FastAPI
    from ssojet import AsyncSSOJetClient, Session
    from ssojet.fastapi import SSOJetAuth

    auth = SSOJetAuth(AsyncSSOJetClient(domain=..., client_id=..., ...))
    app = FastAPI()
    app.include_router(auth.router)

    @app.get("/me")
    async def me(session: Session = Depends(auth.require_session)):
        return session.user

Routes (under ``prefix``, default ``/auth``): ``GET /login``, ``GET /callback``
and ``POST /logout``. Logout is POST-only and refuses cross-origin requests.
"""

from __future__ import annotations

import logging
from typing import Optional

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import PlainTextResponse, RedirectResponse

from . import _web
from ._async.oidc import AsyncSSOJetClient
from .errors import ConfigError, SessionError, SSOJetError
from .session import Session

__all__ = ["SSOJetAuth"]

logger = logging.getLogger("ssojet.fastapi")


class SSOJetAuth:
    def __init__(
        self,
        client: AsyncSSOJetClient,
        *,
        prefix: str = "/auth",
        cookie_secure: Optional[bool] = None,
    ) -> None:
        self.client = client
        self.prefix = prefix.rstrip("/")
        expected = f"{self.prefix}/callback"
        if client.config.callback_path != expected:
            raise ConfigError(
                f"The client's callback_path ({client.config.callback_path}) must be {expected}"
            )
        self.cookies = _web.CookieSettings.for_config(client.config, cookie_secure)
        self.router = APIRouter(prefix=self.prefix, include_in_schema=False)
        self.router.add_api_route("/login", self._login, methods=["GET"])
        self.router.add_api_route("/callback", self._callback, methods=["GET"])
        self.router.add_api_route("/logout", self._logout, methods=["POST"])

    # ------------------------------------------------------------------ helpers

    def apply(self, response: Response, ops: list[_web.CookieOp]) -> None:
        for op in ops:
            if op.delete:
                response.delete_cookie(
                    op.name,
                    path=self.cookies.path,
                    domain=self.cookies.domain,
                    secure=self.cookies.secure,
                    httponly=True,
                    samesite="lax",
                )
            else:
                response.set_cookie(
                    op.name,
                    op.value,
                    max_age=op.max_age,
                    path=self.cookies.path,
                    domain=self.cookies.domain,
                    secure=self.cookies.secure,
                    httponly=True,
                    samesite="lax",
                )

    async def optional_session(self, request: Request) -> Optional[Session]:
        """Dependency: the signed-in session, or ``None``."""
        value = _web.read_session_value(request.cookies)
        if not value:
            return None
        try:
            return self.client.read_session(value)
        except SessionError:
            return None

    async def require_session(self, request: Request) -> Session:
        """Dependency: the signed-in session; 401 when there is none."""
        session = await self.optional_session(request)
        if session is None:
            raise HTTPException(status_code=401, detail="Not signed in")
        return session

    async def access_token(self, request: Request, response: Response) -> str:
        """Dependency: a valid access token, refreshed when near expiry. The
        rewritten session cookie is set on the endpoint's response."""
        session = await self.require_session(request)
        result = await self.client.get_access_token(session)
        if result.changed:
            sealed = self.client.seal_session(result.session)
            self.apply(
                response,
                _web.write_session_ops(sealed, request.cookies, self.client.config.session_ttl),
            )
        return result.access_token

    # ------------------------------------------------------------------- routes

    async def _login(self, request: Request) -> Response:
        q = request.query_params
        start = await self.client.start_login(
            return_to=q.get(_web.RETURN_TO_PARAM) or "/",
            authorization_params=_web.login_params(q),
        )
        response = RedirectResponse(start.authorization_url, status_code=302)
        response.headers["Cache-Control"] = "no-store"
        self.apply(response, [_web.set_transaction_op(start.transaction_cookie)])
        return response

    async def _callback(self, request: Request) -> Response:
        q = request.query_params
        try:
            result = await self.client.handle_callback(
                code=q.get("code"),
                state=q.get("state"),
                transaction_cookie=request.cookies.get(_web.TX_COOKIE),
                error=q.get("error"),
                error_description=q.get("error_description"),
                iss=q.get("iss"),
            )
        except SSOJetError as exc:
            # Never reflect the query string: error text is attacker-controlled.
            logger.warning("SSOJet login failed: %s", exc.code)
            failed = PlainTextResponse("Sign-in failed. Please try again.", status_code=400)
            self.apply(failed, [_web.clear_transaction_op()])
            return failed
        response = RedirectResponse(result.return_to, status_code=302)
        response.headers["Cache-Control"] = "no-store"
        ops = [_web.clear_transaction_op()]
        ops += _web.write_session_ops(result.session_cookie, request.cookies, self.client.config.session_ttl)
        self.apply(response, ops)
        return response

    async def _logout(self, request: Request) -> Response:
        if not _web.is_same_origin_request(
            request.headers.get("origin"), request.headers.get("referer"), self.client.config.app_origin
        ):
            raise HTTPException(status_code=403, detail="Cross-origin logout refused")
        session = await self.optional_session(request)
        return_to = request.query_params.get(_web.RETURN_TO_PARAM) or "/"
        content_type = request.headers.get("content-type", "")
        if content_type.startswith(("application/x-www-form-urlencoded", "multipart/form-data")):
            try:
                form = await request.form()
            except Exception:  # noqa: BLE001 - python-multipart missing or a malformed body
                form = None
            if form is not None:
                value = form.get(_web.RETURN_TO_PARAM)
                if isinstance(value, str) and value:
                    return_to = value
        result = await self.client.logout(return_to=return_to, id_token=session.id_token if session else None)
        response = RedirectResponse(result.redirect_to, status_code=303)
        response.headers["Cache-Control"] = "no-store"
        self.apply(response, _web.clear_session_ops(request.cookies))
        return response
