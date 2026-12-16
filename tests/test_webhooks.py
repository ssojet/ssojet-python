from __future__ import annotations

import pytest

from ssojet import WebhookVerificationError, sign_webhook, verify_webhook

SECRET = "test_secret_123"
BODY = '{"event":"user.created","event_id":"evt_01","data":{"test":true},"created_at":"2023-11-14T22:13:20Z"}'
SIGNATURE = "v1,IA9oKfY9RE9LYwwleXj32iVDqy3dkIcJLaPrk2nyH4I="
TS = 1700000000


def headers(**overrides: str) -> dict[str, str]:
    h = {"webhook-id": "evt_01", "webhook-timestamp": str(TS), "webhook-signature": SIGNATURE}
    h.update(overrides)
    return h


def test_known_answer_vector() -> None:
    assert sign_webhook(SECRET, "evt_01", TS, BODY) == SIGNATURE
    data = verify_webhook(BODY.encode(), headers(), SECRET, now=TS)
    assert data == {
        "event": "user.created",
        "event_id": "evt_01",
        "data": {"test": True},
        "created_at": "2023-11-14T22:13:20Z",
    }


def test_str_payload_and_case_insensitive_headers() -> None:
    h = {"Webhook-Id": "evt_01", "WEBHOOK-TIMESTAMP": str(TS), "Webhook-Signature": SIGNATURE}
    assert verify_webhook(BODY, h, SECRET, now=TS)["event"] == "user.created"


def test_multiple_signatures_and_other_versions_are_ignored() -> None:
    sig = f"v2,abc v1,AAAAinvalid= {SIGNATURE} v1a,zzz"
    assert verify_webhook(BODY, headers(**{"webhook-signature": sig}), SECRET, now=TS)


@pytest.mark.parametrize(
    "tamper",
    [
        lambda b, h: (b.replace("true", "false"), h),
        lambda b, h: (b + " ", h),
        lambda b, h: (b, {**h, "webhook-id": "evt_02"}),
        lambda b, h: (b, {**h, "webhook-timestamp": str(TS + 1)}),
        lambda b, h: (b, {**h, "webhook-signature": SIGNATURE.replace("v1,", "v2,")}),
        lambda b, h: (b, {**h, "webhook-signature": "v1," + "A" * 44}),
        lambda b, h: (b, {**h, "webhook-signature": "garbage"}),
        lambda b, h: (b, {**h, "webhook-signature": "v1,"}),
    ],
)
def test_tampering_is_rejected(tamper) -> None:  # type: ignore[no-untyped-def]
    body, h = tamper(BODY, headers())
    with pytest.raises(WebhookVerificationError) as info:
        verify_webhook(body, h, SECRET, now=TS)
    assert info.value.code == "invalid_signature"


def test_wrong_secret() -> None:
    with pytest.raises(WebhookVerificationError, match="signature"):
        verify_webhook(BODY, headers(), "other_secret", now=TS)


def test_secret_is_not_base64_decoded() -> None:
    # A Svix-style "whsec_" secret is used verbatim, as SSOJet does.
    secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
    sig = sign_webhook(secret, "evt_01", TS, BODY)
    assert verify_webhook(BODY, headers(**{"webhook-signature": sig}), secret, now=TS)


def test_tolerance_window() -> None:
    assert verify_webhook(BODY, headers(), SECRET, now=TS + 300)
    assert verify_webhook(BODY, headers(), SECRET, now=TS - 300)
    with pytest.raises(WebhookVerificationError) as old:
        verify_webhook(BODY, headers(), SECRET, now=TS + 301)
    assert old.value.code == "timestamp_too_old"
    with pytest.raises(WebhookVerificationError) as future:
        verify_webhook(BODY, headers(), SECRET, now=TS - 301)
    assert future.value.code == "timestamp_in_future"
    assert verify_webhook(BODY, headers(), SECRET, tolerance=10_000, now=TS + 9_000)


def test_default_now_rejects_old_delivery() -> None:
    with pytest.raises(WebhookVerificationError, match="too old"):
        verify_webhook(BODY, headers(), SECRET)


@pytest.mark.parametrize("missing", ["webhook-id", "webhook-timestamp", "webhook-signature"])
def test_missing_headers(missing: str) -> None:
    h = headers()
    del h[missing]
    with pytest.raises(WebhookVerificationError) as info:
        verify_webhook(BODY, h, SECRET, now=TS)
    assert info.value.code == "missing_header"
    with pytest.raises(WebhookVerificationError):
        verify_webhook(BODY, {**headers(), missing: ""}, SECRET, now=TS)


def test_legacy_header_alone_is_not_accepted() -> None:
    h = {"ssojet-signature": "ABCDEF", "webhook-id": "evt_01", "webhook-timestamp": str(TS)}
    with pytest.raises(WebhookVerificationError, match="webhook-signature"):
        verify_webhook(BODY, h, SECRET, now=TS)


@pytest.mark.parametrize("ts", ["abc", "-1", "1.5", "1e9", "１７００"])
def test_invalid_timestamps(ts: str) -> None:
    with pytest.raises(WebhookVerificationError) as info:
        verify_webhook(BODY, headers(**{"webhook-timestamp": ts}), SECRET, now=TS)
    assert info.value.code == "invalid_timestamp"


def test_argument_validation() -> None:
    with pytest.raises(WebhookVerificationError, match="secret"):
        verify_webhook(BODY, headers(), "", now=TS)
    with pytest.raises(WebhookVerificationError, match="raw body"):
        verify_webhook({"event": 1}, headers(), SECRET, now=TS)  # type: ignore[arg-type]
    with pytest.raises(WebhookVerificationError, match="tolerance"):
        verify_webhook(BODY, headers(), SECRET, tolerance=-1, now=TS)
    with pytest.raises(WebhookVerificationError, match="too long"):
        verify_webhook(BODY, headers(**{"webhook-signature": "v1," + "A" * 9000}), SECRET, now=TS)


def test_signed_non_json_or_non_object_bodies() -> None:
    for body in ("not json", "[1,2]"):
        sig = sign_webhook(SECRET, "evt_01", TS, body)
        with pytest.raises(WebhookVerificationError) as info:
            verify_webhook(body, headers(**{"webhook-signature": sig}), SECRET, now=TS)
        assert info.value.code == "invalid_payload"
    raw = bytearray(BODY.encode())
    assert verify_webhook(raw, headers(), SECRET, now=TS)
