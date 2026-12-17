"""Django integration: ``pip install "ssojet[django]"``.

1. Configure the client in ``settings.py``::

       SSOJET = {
           "DOMAIN": "acme.auth.ssojet.com",
           "CLIENT_ID": env("SSOJET_CLIENT_ID"),
           "CLIENT_SECRET": env("SSOJET_CLIENT_SECRET"),
           "APP_BASE_URL": "https://app.example.com",
           "SESSION_SECRETS": [env("SSOJET_SESSION_ENCRYPTION_KEY")],
       }
       MIDDLEWARE = [..., "ssojet.django.middleware.SSOJetMiddleware"]

2. Route ``path("auth/", include("ssojet.django.urls"))``: ``GET auth/login``,
   ``GET auth/callback`` and ``POST auth/logout``. Logout is POST-only and is
   protected by Django's CSRF middleware, so include ``{% csrf_token %}`` in
   the logout form.

3. Read ``request.ssojet_session`` (a :class:`ssojet.Session` or ``None``), or
   decorate views with :func:`ssojet.django.login_required`.
"""

from __future__ import annotations

from .helpers import get_access_token, get_client, login_required, reset_client

__all__ = ["get_access_token", "get_client", "login_required", "reset_client"]
