from __future__ import annotations

from typing import Any

import pytest

from conftest import client_kwargs
from ssojet import ConfigError
from ssojet.config import validate_config


def cfg(**overrides: Any):  # type: ignore[no-untyped-def]
    return validate_config(**client_kwargs(**overrides))


def test_defaults() -> None:
    c = cfg()
    assert c.domain == "tenant.auth.ssojet.test"
    assert c.issuer == c.discovery_issuer == "https://tenant.auth.ssojet.test/"
    assert c.discovery_url == "https://tenant.auth.ssojet.test/.well-known/openid-configuration"
    assert c.redirect_uri == "https://app.example.test/auth/callback"
    assert c.app_origin == "https://app.example.test"
    assert c.scope == "openid profile email offline_access"
    assert c.clock_tolerance == 60
    assert c.is_https and not c.is_local
    assert "client_secret" not in repr(c)
    assert "session_secrets" not in repr(c)


def test_normalisation() -> None:
    c = cfg(
        domain=" https://Tenant.auth.ssojet.test/ ",
        app_base_url="https://app.example.test/base/",
        session_secrets="x" * 31 + "y",
    )
    assert c.domain == "Tenant.auth.ssojet.test"
    assert c.redirect_uri == "https://app.example.test/base/auth/callback"
    assert c.session_secrets == ("x" * 31 + "y",)


@pytest.mark.parametrize(
    "overrides",
    [
        {"domain": ""},
        {"domain": "https://"},
        {"domain": "tenant.test/path"},
        {"domain": "user@tenant.test"},
        {"client_id": " "},
        {"client_secret": ""},
        {"app_base_url": ""},
        {"app_base_url": "app.example.test"},
        {"app_base_url": "http://app.example.test"},
        {"app_base_url": "https://app.example.test/?x=1"},
        {"session_secrets": []},
        {"session_secrets": ["short"]},
        {"session_secrets": ["a" * 40]},
        {"session_secrets": [" " * 40]},
        {"callback_path": "auth/callback"},
        {"callback_path": "//evil/callback"},
        {"clock_tolerance": -1},
        {"clock_tolerance": 3600},
        {"session_ttl": 0},
        {"issuer": " "},
        {"issuer": "http://tenant.auth.ssojet.test/v1"},
        {"issuer": "https://tenant.auth.ssojet.test/v1?x=1"},
    ],
)
def test_invalid(overrides: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        cfg(**overrides)


def test_http_allowed_for_localhost() -> None:
    c = cfg(app_base_url="http://localhost:8000")
    assert c.is_local and not c.is_https


def test_issuer_resolution() -> None:
    v1 = cfg(issuer="https://tenant.auth.ssojet.test/v1")
    assert v1.issuer == v1.discovery_issuer == "https://tenant.auth.ssojet.test/v1/"
    assert v1.discovery_url == "https://tenant.auth.ssojet.test/v1/.well-known/openid-configuration"
    custom = cfg(issuer="https://login.acme.test")
    assert custom.issuer == "https://login.acme.test"
    assert custom.discovery_issuer == "https://tenant.auth.ssojet.test/"
