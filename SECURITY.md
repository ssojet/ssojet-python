# Security Policy

## Supported versions

Security fixes are released for the latest minor version of `ssojet`.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem.

Report it privately through GitHub:
<https://github.com/ssojet/ssojet-python/security/advisories/new>

Include the affected version, a description, and steps to reproduce. We aim to
acknowledge a report within 3 business days and will keep you updated until it
is fixed and released.

## Scope

In scope: everything in this package, in particular

- ID-token verification (signature, algorithm, issuer, audience, expiry, nonce);
- the PKCE, `state` and `nonce` handling of the login flow;
- session and transaction cookie encryption;
- `return_to` validation (open redirects) and the logout CSRF checks of the
  Django, Flask and FastAPI helpers;
- webhook signature verification;
- leaks of credentials or tokens through errors, logs or `repr`.

Problems in the SSOJet service itself should also be reported through the
address above; we will route them.

## Design notes

- ID tokens are accepted only when RS256-signed. The algorithm is checked
  before any key is fetched, so `none` and HMAC key-confusion tokens are
  refused outright.
- An unknown `kid` causes at most one JWKS re-fetch per 30 seconds, so forged
  tokens cannot be used to flood the JWKS endpoint.
- Cookies are sealed with AES-256-GCM (compact JWE, `dir`/`A256GCM`), carry an
  expiry, and are `HttpOnly`, `SameSite=Lax` and `Secure` on https.
- `state` and `nonce` are 256-bit random values from `secrets`, compared in
  constant time.
- Management API path parameters are percent-encoded and dot segments are
  refused.
