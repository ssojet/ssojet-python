"""Flask integration: ``pip install "ssojet[flask]"``.

.. code-block:: python

    from flask import Flask
    from ssojet import SSOJetClient
    from ssojet.flask import SSOJetFlask

    app = Flask(__name__)
    auth = SSOJetFlask(app, SSOJetClient(domain=..., client_id=..., ...))

    @app.get("/dashboard")
    @auth.login_required
    def dashboard():
        return f"Hello {auth.session.user['email']}"

Routes (under ``url_prefix``, default ``/auth``): ``GET /login``,
``GET /callback`` and ``POST /logout``. Logout is POST-only and refuses
cross-origin requests, so a third-party page cannot sign users out.
"""

from __future__ import annotations

import functools
import logging
from typing import Any, Callable, Optional, TypeVar, cast
from urllib.parse import urlencode

from flask import Blueprint, Flask, Response, abort, current_app, g, redirect, request

from . import _web
from ._sync.oidc import SSOJetClient
from .errors import ConfigError, SessionError, SSOJetError
from .session import Session
from .transaction import sanitize_return_to

__all__ = ["SSOJetFlask", "current_auth"]

F = TypeVar("F", bound=Callable[..., Any])
logger = logging.getLogger("ssojet.flask")
_EXTENSION_KEY = "ssojet"


class SSOJetFlask:
    def __init__(
        self,
        app: Optional[Flask] = None,
        client: Optional[SSOJetClient] = None,
        *,
        url_prefix: str = "/auth",
        cookie_secure: Optional[bool] = None,
        login_path: Optional[str] = None,
    ) -> None:
        self.client = client
        self.url_prefix = url_prefix.rstrip("/")
        self._cookie_secure = cookie_secure
        self._login_path = login_path
        if app is not None:
            self.init_app(app, client)

    def init_app(self, app: Flask, client: Optional[SSOJetClient] = None) -> None:
        if client is not None:
            self.client = client
        if self.client is None:
            raise ConfigError("SSOJetFlask needs an SSOJetClient")
        expected = f"{self.url_prefix}/callback"
        if self.client.config.callback_path != expected:
            raise ConfigError(
                f"The client's callback_path ({self.client.config.callback_path}) must be {expected}"
            )
        self.cookies = _web.CookieSettings.for_config(self.client.config, self._cookie_secure)

        bp = Blueprint("ssojet", __name__, url_prefix=self.url_prefix or None)
        bp.add_url_rule("/login", "login", self._login, methods=["GET"])
        bp.add_url_rule("/callback", "callback", self._callback, methods=["GET"])
        bp.add_url_rule("/logout", "logout", self._logout, methods=["POST"])
        app.register_blueprint(bp)
        app.after_request(self._write_pending_session)
        app.extensions[_EXTENSION_KEY] = self

    # ------------------------------------------------------------------ helpers

    @property
    def _client(self) -> SSOJetClient:
        if self.client is None:  # pragma: no cover - init_app guarantees it
            raise ConfigError("SSOJetFlask is not initialised")
        return self.client

    def _apply(self, response: Response, ops: list[_web.CookieOp]) -> Response:
        for op in ops:
            if op.delete:
                response.delete_cookie(
                    op.name,
                    path=self.cookies.path,
                    domain=self.cookies.domain,
                    secure=self.cookies.secure,
                    httponly=True,
                    samesite=self.cookies.samesite,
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
                    samesite=self.cookies.samesite,
                )
        return response

    @property
    def session(self) -> Optional[Session]:
        """The signed-in session for this request, or ``None``."""
        if "_ssojet_session" not in g:
            value = _web.read_session_value(request.cookies)
            session: Optional[Session] = None
            if value:
                try:
                    session = self._client.read_session(value)
                except SessionError:
                    session = None
            g._ssojet_session = session
        return cast(Optional[Session], g._ssojet_session)

    @property
    def user(self) -> Optional[dict[str, Any]]:
        session = self.session
        return dict(session.user) if session else None

    def get_access_token(self) -> str:
        """A valid access token for the signed-in user, refreshed when near
        expiry (the session cookie is rewritten on the response). Aborts 401
        when no one is signed in."""
        session = self.session
        if session is None:
            abort(401)
        result = self._client.get_access_token(session)
        if result.changed:
            g._ssojet_session = result.session
            g._ssojet_pending = result.session
        return result.access_token

    def login_required(self, view: F) -> F:
        """Redirects anonymous visitors to the login route, then back here."""

        @functools.wraps(view)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if self.session is None:
                target = request.full_path if request.query_string else request.path
                login = self._login_path or f"{self.url_prefix}/login"
                return redirect(f"{login}?{urlencode({_web.RETURN_TO_PARAM: sanitize_return_to(target)})}")
            return view(*args, **kwargs)

        return cast(F, wrapper)

    def _write_pending_session(self, response: Response) -> Response:
        pending = g.pop("_ssojet_pending", None)
        if isinstance(pending, Session):
            sealed = self._client.seal_session(pending)
            ops = _web.write_session_ops(sealed, request.cookies, self._client.config.session_ttl)
            self._apply(response, ops)
        return response

    # ------------------------------------------------------------------- routes

    def _login(self) -> Response:
        start = self._client.start_login(
            return_to=request.args.get(_web.RETURN_TO_PARAM, "/"),
            authorization_params=_web.login_params(request.args),
        )
        response = cast(Response, redirect(start.authorization_url, code=302))
        response.headers["Cache-Control"] = "no-store"
        return self._apply(response, [_web.set_transaction_op(start.transaction_cookie)])

    def _callback(self) -> Response:
        args = request.args
        try:
            result = self._client.handle_callback(
                code=args.get("code"),
                state=args.get("state"),
                transaction_cookie=request.cookies.get(_web.TX_COOKIE),
                error=args.get("error"),
                error_description=args.get("error_description"),
                iss=args.get("iss"),
            )
        except SSOJetError as exc:
            # Never reflect the query string: error text is attacker-controlled.
            logger.warning("SSOJet login failed: %s", exc.code)
            response = Response("Sign-in failed. Please try again.", status=400, mimetype="text/plain")
            return self._apply(response, [_web.clear_transaction_op()])
        response = cast(Response, redirect(result.return_to, code=302))
        response.headers["Cache-Control"] = "no-store"
        ops = [_web.clear_transaction_op()]
        ops += _web.write_session_ops(result.session_cookie, request.cookies, self._client.config.session_ttl)
        return self._apply(response, ops)

    def _logout(self) -> Response:
        if not _web.is_same_origin_request(
            request.headers.get("Origin"), request.headers.get("Referer"), self._client.config.app_origin
        ):
            abort(403)
        session = self.session
        return_to = request.form.get(_web.RETURN_TO_PARAM) or request.args.get(_web.RETURN_TO_PARAM) or "/"
        result = self._client.logout(return_to=return_to, id_token=session.id_token if session else None)
        response = cast(Response, redirect(result.redirect_to, code=303))
        response.headers["Cache-Control"] = "no-store"
        g._ssojet_session = None
        return self._apply(response, _web.clear_session_ops(request.cookies))


def current_auth() -> SSOJetFlask:
    """The :class:`SSOJetFlask` registered on the current app."""
    return cast(SSOJetFlask, current_app.extensions[_EXTENSION_KEY])
