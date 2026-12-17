# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- The framework login and logout routes read the `returnTo` query parameter
  (and `returnTo` logout form field), the same name as the JavaScript SDKs.
- The documented session secret environment variable is now
  `SSOJET_SESSION_ENCRYPTION_KEY`.

### Fixed

- The Django, Flask and FastAPI login routes now forward `connection_id`,
  `connection`, `organization`, `login_hint` and `prompt` to `/authorize`;
  they were dropped. No other query parameter is forwarded.

## [0.1.0]

### Added

- `SSOJetClient` and `AsyncSSOJetClient`: OpenID Connect authorization code
  flow with PKCE (`S256`), `state` and `nonce`; discovery with caching; ID-token
  verification against the JWKS with key-rotation re-fetch; encrypted session
  cookies compatible with `@ssojet/server-js`; token refresh; userinfo; logout
  URL.
- `ManagementClient` and `AsyncManagementClient`: users, organizations,
  members and member roles, invitations, roles, permissions, directories,
  admin portal, webhooks and events; cached client-credentials token; retries
  with backoff and jitter honouring `Retry-After`; cursor iterators; typed
  exceptions.
- `verify_webhook` and `sign_webhook` for Standard Webhooks signatures.
- Django, Flask and FastAPI helpers (`ssojet[django]`, `ssojet[flask]`,
  `ssojet[fastapi]`).
