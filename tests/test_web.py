"""Cookie chunking and the logout origin check shared by the framework helpers."""

from __future__ import annotations

import pytest

from ssojet import _web


def test_small_session_is_one_cookie_and_clears_stale_chunks() -> None:
    ops = _web.write_session_ops("abc", {"__ssojet_session.0": "x", "__ssojet_session.1": "y"}, 60)
    assert ops[0] == _web.CookieOp("__ssojet_session", "abc", 60)
    assert {(o.name, o.delete) for o in ops[1:]} == {
        ("__ssojet_session.0", True),
        ("__ssojet_session.1", True),
    }


def test_large_session_is_chunked_and_read_back() -> None:
    value = "v" * 9000
    ops = _web.write_session_ops(value, {"__ssojet_session": "old", "__ssojet_session.5": "stale"}, 60)
    names = [(o.name, o.delete) for o in ops]
    assert names[0] == ("__ssojet_session", True)
    assert ("__ssojet_session.0", False) in names
    assert ("__ssojet_session.2", False) in names
    assert ("__ssojet_session.5", True) in names
    jar = {o.name: o.value for o in ops if not o.delete}
    assert _web.read_session_value(jar) == value
    assert all(len(v) <= 3800 for v in jar.values())


def test_oversized_session_is_refused() -> None:
    with pytest.raises(ValueError, match="too large"):
        _web.write_session_ops("v" * 3800 * 11, {}, 60)


def test_read_session_value() -> None:
    assert _web.read_session_value({}) is None
    assert _web.read_session_value({"__ssojet_session": "a"}) == "a"
    assert (
        _web.read_session_value(
            {"__ssojet_session.0": "a", "__ssojet_session.1": "b", "__ssojet_session.3": "z"}
        )
        == "ab"
    )


def test_clear_ops() -> None:
    ops = _web.clear_session_ops({"__ssojet_session.0": "x", "__ssojet_session.99": "ignored", "other": "1"})
    assert [o.name for o in ops] == ["__ssojet_session", "__ssojet_session.0"]
    assert _web.clear_transaction_op().delete
    assert _web.set_transaction_op("s").max_age == 600


@pytest.mark.parametrize(
    ("origin", "referer", "ok"),
    [
        ("https://app.example.test", None, True),
        ("https://APP.example.test", None, True),
        ("https://app.example.test:8443", None, False),
        ("http://app.example.test", None, False),
        ("https://evil.test", "https://app.example.test/x", False),
        ("null", "https://app.example.test/x", True),
        (None, "https://app.example.test/settings?x=1", True),
        (None, "https://evil.test/", False),
        (None, "/relative", False),
        (None, None, False),
    ],
)
def test_same_origin(origin: str | None, referer: str | None, ok: bool) -> None:
    assert _web.is_same_origin_request(origin, referer, "https://app.example.test") is ok
