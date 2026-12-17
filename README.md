<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://ssojet.com/images/logo-white.png">
    <source media="(prefers-color-scheme: light)" srcset="https://ssojet.com/images/logo-black.png">
    <img alt="SSOJet" src="https://ssojet.com/images/logo-black.png" width="220">
  </picture>

# ssojet

**The official SSOJet SDK for Python**

Enterprise SSO login (OpenID Connect + PKCE), the SSOJet Management API, and webhook verification,
with helpers for Django, Flask and FastAPI.

<p>
<a href="https://pypi.org/project/ssojet/"><img src="https://img.shields.io/pypi/v/ssojet.svg"></a>
<a href="https://pypi.org/project/ssojet/"><img src="https://img.shields.io/pypi/pyversions/ssojet.svg"></a>
<a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
</p>

Documentation: https://ssojet.com/docs

</div>

---

## Overview

`ssojet` lets a Python backend:

- **Sign users in** with SSOJet using the OpenID Connect authorization code flow with PKCE (`S256`),
  with `state` and `nonce` checks, ID-token verification against SSOJet's JWKS, encrypted session
  cookies and automatic token refresh.
- **Manage your project** through the Management API: users, organizations and their members,
  roles, permissions, invitations, SCIM directories, the IT-admin portal, webhooks and events.
- **Verify webhooks** SSOJet sends you (Standard Webhooks signatures).

Every client comes in a synchronous and an asynchronous flavour with the same methods. The package
is fully typed (`py.typed`) and depends only on `httpx` and `PyJWT[crypto]`.

Requires Python 3.10 or later.

## Installation

```bash
pip install ssojet
pip install "ssojet[django]"   # or [flask], [fastapi]
```

## Configuration

Create a **web application** in the SSOJet dashboard for sign-in, and a **machine-to-machine
application** for the Management API. Register `https://<your app>/auth/callback` as a redirect URI.

```bash
SSOJET_DOMAIN=your-tenant.auth.ssojet.com
SSOJET_CLIENT_ID=...
SSOJET_CLIENT_SECRET=...
SSOJET_SESSION_ENCRYPTION_KEY=$(python -c "import secrets; print(secrets.token_urlsafe(32))")
```

`session_secrets` encrypts the session and login-transaction cookies (AES-256-GCM). Use a random value
of at least 32 characters. To rotate it, put the new secret first: cookies sealed with any listed
secret still open, and new ones are sealed with the first.

---

## Quick start: Django

```python
# settings.py
import os

SSOJET = {
    "DOMAIN": os.environ["SSOJET_DOMAIN"],
    "CLIENT_ID": os.environ["SSOJET_CLIENT_ID"],
    "CLIENT_SECRET": os.environ["SSOJET_CLIENT_SECRET"],
    "APP_BASE_URL": "https://app.example.com",
    "SESSION_SECRETS": [os.environ["SSOJET_SESSION_ENCRYPTION_KEY"]],
}

MIDDLEWARE = [
    # ... Django's defaults, including CsrfViewMiddleware ...
    "ssojet.django.middleware.SSOJetMiddleware",
]
```

```python
# urls.py
from django.urls import include, path

urlpatterns = [
    path("auth/", include("ssojet.django.urls")),  # auth/login, auth/callback, auth/logout
]
```

```python
# views.py
from django.http import JsonResponse
from ssojet.django import get_access_token, login_required

@login_required
def dashboard(request):
    user = request.ssojet_session.user          # verified ID-token claims
    token = get_access_token(request)           # refreshed automatically when near expiry
    return JsonResponse({"email": user["email"]})
```

Sign-out is a POST, protected by Django's CSRF middleware:

```html
<form method="post" action="/auth/logout">{% csrf_token %}<button>Sign out</button></form>
```

## Quick start: Flask

```python
import os
from flask import Flask
from ssojet import SSOJetClient
from ssojet.flask import SSOJetFlask

app = Flask(__name__)
auth = SSOJetFlask(
    app,
    SSOJetClient(
        domain=os.environ["SSOJET_DOMAIN"],
        client_id=os.environ["SSOJET_CLIENT_ID"],
        client_secret=os.environ["SSOJET_CLIENT_SECRET"],
        app_base_url="https://app.example.com",
        session_secrets=[os.environ["SSOJET_SESSION_ENCRYPTION_KEY"]],
    ),
)  # adds GET /auth/login, GET /auth/callback, POST /auth/logout

@app.get("/dashboard")
@auth.login_required
def dashboard():
    return {"email": auth.user["email"], "token": auth.get_access_token()}
```

```html
<form method="post" action="/auth/logout"><button>Sign out</button></form>
```

## Quick start: FastAPI

```python
import os
from fastapi import Depends, FastAPI
from ssojet import AsyncSSOJetClient, Session
from ssojet.fastapi import SSOJetAuth

auth = SSOJetAuth(
    AsyncSSOJetClient(
        domain=os.environ["SSOJET_DOMAIN"],
        client_id=os.environ["SSOJET_CLIENT_ID"],
        client_secret=os.environ["SSOJET_CLIENT_SECRET"],
        app_base_url="https://app.example.com",
        session_secrets=[os.environ["SSOJET_SESSION_ENCRYPTION_KEY"]],
    )
)
app = FastAPI()
app.include_router(auth.router)  # GET /auth/login, GET /auth/callback, POST /auth/logout

@app.get("/me")
async def me(session: Session = Depends(auth.require_session)):
    return session.user

@app.get("/orders")
async def orders(access_token: str = Depends(auth.access_token)):
    ...  # call your API with access_token; a refreshed session cookie is set for you
```

Install `python-multipart` if your logout form posts a `returnTo` field.

## What the framework helpers do

| Route | Method | Behaviour |
|---|---|---|
| `/auth/login?returnTo=/path` | GET | Starts the login and redirects to SSOJet. `returnTo` must be a same-origin path; anything else becomes `/`. Only `connection_id`, `connection`, `organization`, `login_hint` and `prompt` are forwarded to `/authorize` (e.g. `/auth/login?login_hint=jane@acme.com&connection=acme-okta`); any other query parameter is dropped. |
| `/auth/callback` | GET | Checks `state`, exchanges the code with the PKCE verifier, verifies the ID token and `nonce`, sets the session cookie and redirects to `returnTo`. On failure it answers 400 with a fixed message: callback parameters are never reflected. |
| `/auth/logout` | POST | Refuses cross-origin requests (`Origin`, or failing that `Referer`, must be your app; Django also checks its CSRF token), clears the session and redirects to the `returnTo` path (form field or query parameter). |

Cookies (`__ssojet_session`, `__ssojet_tx`) are encrypted, `HttpOnly`, `SameSite=Lax`, `Path=/`, and
`Secure` whenever `app_base_url` is https (plain http is accepted for `localhost` only). A session
too large for one cookie is split across `__ssojet_session.0`, `.1`, and so on. The cookie names and
the encryption format are the same as the SSOJet JavaScript SDKs', so a Python and a Node service on
one domain can share a session.

## Using the login client directly

For other frameworks, call the client and set the cookies yourself:

```python
from ssojet import SSOJetClient

client = SSOJetClient(
    domain="your-tenant.auth.ssojet.com",
    client_id="...",
    client_secret="...",
    app_base_url="https://app.example.com",
    session_secrets=["..."],
)

start = client.start_login(return_to="/dashboard", authorization_params={"connection": "acme-okta"})
# Redirect to start.authorization_url; store start.transaction_cookie (HttpOnly, 10 minutes).

result = client.handle_callback(code=code, state=state, transaction_cookie=tx_cookie, error=error, iss=iss)
# Store result.session_cookie, delete the transaction cookie, redirect to result.return_to.

session = client.read_session(session_cookie)
token = client.get_access_token(session)        # when token.changed, re-seal token.session
logout = client.logout(return_to="/", id_token=session.id_token)
claims = client.userinfo(session.access_token)
```

`AsyncSSOJetClient` has the same methods as coroutines. Create one client at start-up and share it:
it caches the discovery document (one hour, and served stale if a refresh fails) and the JWKS (ten
minutes; an unknown `kid` triggers one re-fetch, at most once every 30 seconds).

ID tokens must be RS256-signed by a key in the JWKS and carry the expected `iss`, `aud` (and `azp`
when there are several audiences), `exp`, `iat` and `sub`, and the login's `nonce`. `exp`, `nbf` and
`iat` allow 60 seconds of clock skew (`clock_tolerance`). Any other algorithm, `none` included, is
refused before a key is looked up.

### Issuer

Tokens are issued by `https://<domain>/` and almost every project leaves `issuer` unset. If your
project uses the `/v1/` OIDC endpoints, pass `issuer="https://<domain>/v1/"`; for a custom token
issuer set in the dashboard, pass that exact value. A token from any other issuer is refused.

---

## Management API

```python
import os
from ssojet import ManagementClient

ssojet = ManagementClient(
    os.environ["SSOJET_MANAGEMENT_CLIENT_ID"],
    os.environ["SSOJET_MANAGEMENT_CLIENT_SECRET"],
)

# A management token can act on every organization in the project:
# check the signed-in user may manage this one first.
if not ssojet.organizations.is_admin(org_id, session.sub):
    raise PermissionError("not an administrator of this organization")

org = ssojet.organizations.create(name="acme", domains=["acme.com"], display_name="Acme Inc")

for user in ssojet.users.iter(search="jane"):  # follows next_cursor for you
    print(user.id, user.email)

member_role = next(r for r in ssojet.roles.iter() if r.name == "Member")
ssojet.invitations.create(
    org.id,
    invitee="new.member@acme.com",
    inviter=session.user["email"],
    role_ids=[member_role.id],
)

portal = ssojet.admin_portal.create_session(org.id, duration="1h")  # send portal.url to the IT admin
```

The async client is `AsyncManagementClient`; iterate its lists with `async for`.

| Resource | Methods |
|---|---|
| `users` | `list`, `iter`, `get`, `create`, `update`, `delete`, `list_organizations`, `list_roles`, `list_permissions`, `assign_roles` |
| `organizations` | `list`, `iter`, `get`, `create`, `update`, `delete`, `list_members`, `iter_members`, `add_members`, `remove_members`, `get_member_roles`, `assign_member_roles`, `is_admin` |
| `invitations` | `create`, `list`, `iter`, `resend`, `revoke`, `accept` |
| `roles` | `list`, `iter`, `get`, `create`, `update`, `delete`, `set_permissions` |
| `permissions` | `list`, `iter`, `get`, `create`, `update`, `delete` |
| `directories` | `list`, `iter`, `get`, `list_users`, `iter_users`, `get_user`, `list_groups`, `iter_groups`, `get_group` |
| `admin_portal` | `create_session`, `get_session`, `revoke_session`, `generate_link` |
| `webhooks` | `list`, `create`, `update`, `delete`, `test` |
| `events` | `list`, `iter`, `get` |

`list` methods return a `Page` (`.data`, `.next_cursor`); `iter` methods yield every item and stop
at the last page. `request(method, path, ...)` calls any other endpoint. SSOJet's API calls
organizations *tenants*; this SDK says *organization* in its names and sends the API's own field
names on the wire. Every model keeps the full response in `.raw`.

Behaviour:

- The client-credentials token is cached, renewed a minute before it expires, shared by concurrent
  calls, and renewed once if SSOJet rejects it.
- Rate-limited requests (429, or SSOJet's 401 with error code 1030) are retried for every method;
  5xx responses and dropped connections only for idempotent methods (GET, PUT, DELETE), and a
  connection that never opened for any method. Retries use exponential backoff with jitter, honour
  `Retry-After` up to 60 seconds, and stop after `max_retries` (default 2).
- Every path segment is percent-encoded and `.`/`..` are refused, so an ID can never change which
  endpoint is called. Query values are encoded by `httpx`.
- Failures raise a subclass of `ManagementApiError` (`BadRequestError`, `AuthenticationError`,
  `PermissionDeniedError`, `NotFoundError`, `ConflictError`, `RateLimitError`, `ServerError`,
  `NetworkError`) with `status`, `code`, `error_code` and `request_id`. Messages never contain the
  client secret or tokens, and secret-bearing fields (webhook secrets, invitation links, portal
  tokens, SCIM tokens) are left out of `repr`.

Notes on the current API:

- `users.assign_roles` uses `POST /tenants/{id}/users/{id}/roles`; `PUT /users/{id}/roles` expects
  an internal membership ID that no endpoint returns.
- `users.list_permissions` returns the user's roles per organization, each with its permission
  names: that is what SSOJet returns for that path today.
- `invitations.resend` sends a new link but keeps the original expiry.
- A delete or update that SSOJet acknowledges with `false` raises `ManagementApiError` with code
  `not_applied` instead of passing silently.

---

## Webhooks

```python
import os
from flask import request
from ssojet import WebhookVerificationError, verify_webhook

@app.post("/webhooks/ssojet")
def ssojet_webhook():
    try:
        event = verify_webhook(request.get_data(), request.headers, os.environ["SSOJET_WEBHOOK_SECRET"])
    except WebhookVerificationError:
        return "", 400
    handle(event["event"], event["data"])
    return "", 204
```

Pass the **raw** request body. `verify_webhook` checks the `webhook-signature` header (HMAC-SHA256
over `webhook-id.webhook-timestamp.body`, as space-separated `v1,<base64>` entries, compared in
constant time) and rejects deliveries whose `webhook-timestamp` is more than `tolerance` seconds
(default 300) in the past or the future. The secret is the endpoint's (`Webhook.secret`), used
exactly as shown. The legacy `ssojet-signature` header is not accepted. To reject replays inside the
tolerance window, record each `webhook-id` you process. `sign_webhook` produces signatures for tests
of your own handler.

---

## Errors

Every exception derives from `ssojet.SSOJetError` and has a stable `code`:

| Exception | Raised when |
|---|---|
| `ConfigError` | Invalid configuration or arguments |
| `DiscoveryError` | The discovery document cannot be read or is invalid |
| `CallbackError` | The callback is invalid: an IdP error, a missing or forged `state`, an expired transaction |
| `TokenError` | A token request failed, or an ID token failed verification |
| `SessionError` | A session cookie cannot be opened |
| `ManagementApiError` | A Management API request failed (see above) |
| `WebhookVerificationError` | A webhook delivery failed verification |

`CallbackError.error` and `.error_description` come from the callback query string and are
attacker-controlled: escape them before display.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e . --group dev        # pip 25.1 or later
pytest --cov=ssojet
ruff check . && ruff format --check . && mypy
```

`src/ssojet/_sync` is generated from `src/ssojet/_async` by `python scripts/unasync.py`: edit the
async code and regenerate. A test fails when the two differ.

## Security

Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md), and not in a
public issue.

## License

MIT. See [LICENSE](LICENSE).
