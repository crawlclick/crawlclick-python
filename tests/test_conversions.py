from __future__ import annotations

import json
from email.utils import formatdate

import pytest

from crawlclick import TransportError
from crawlclick.conversions import (
    ConversionNotDelivered,
    ConversionRefused,
    ConversionsClient,
    capture_click_id,
    is_click_id,
)

from .conftest import FakeClock, FakeTransport, response

CLICK = "3f9a0c4e1b7d42a8966e05c3d1f8ab27"


def client(fake: FakeTransport, clock: FakeClock | None = None) -> ConversionsClient:
    clock = clock or FakeClock()
    return ConversionsClient(
        conversion_key="cck_test", transport=fake, sleep=clock.sleep, jitter=lambda: 0.0, clock=clock
    )


@pytest.mark.parametrize(
    ("value", "ok"),
    [
        (CLICK, True),
        (CLICK.upper(), True),
        (CLICK[:-1], False),
        (CLICK + "0", False),
        ("g" * 32, False),
        ("", False),
        (None, False),
        (32, False),
    ],
)
def test_is_click_id(value: object, ok: bool) -> None:
    assert is_click_id(value) is ok


@pytest.mark.parametrize(
    "source",
    [
        f"https://shop.example/p?ref=ai&cc_click={CLICK}#top",
        f"/p?cc_click={CLICK}",
        f"?cc_click={CLICK}&x=1",
        f"cc_click={CLICK}",
        {"cc_click": CLICK},
        {"cc_click": [CLICK, "other"]},
        {"cc_click": f"  {CLICK} "},
    ],
)
def test_capture_click_id(source: object) -> None:
    assert capture_click_id(source) == CLICK  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "source",
    ["https://shop.example/p?ref=ai", "https://shop.example/p#cc_click=" + CLICK, {"cc_click": "nope"}, {}],
)
def test_capture_rejects_missing_or_malformed(source: object) -> None:
    assert capture_click_id(source) is None  # type: ignore[arg-type]


@pytest.mark.parametrize("status", ["accepted", "pending", "duplicate"])
def test_202_answers_are_final(status: str) -> None:
    fake = FakeTransport([response(202, {"status": status})])
    assert client(fake).report(f" {CLICK}\n") == status
    (request,) = fake.requests
    assert request.url == "https://api.crawlclick.com/v1/conversions"
    assert request.headers["Authorization"] == "Bearer cck_test"
    assert json.loads(request.body or b"") == {"click_id": CLICK}


def test_unknown_click_is_final() -> None:
    fake = FakeTransport([response(404, {"status": "unknown_click"})])
    assert client(fake).report(CLICK) == "unknown_click"
    assert len(fake.requests) == 1


@pytest.mark.parametrize(
    ("status", "body", "code"),
    [
        (401, {"error": "a conversion key is required", "code": "invalid_key"}, "invalid_key"),
        (400, {"error": "bad body", "code": "bad_request"}, "bad_request"),
        (
            404,
            {"error": "the CrawlClick app is not enabled on this deployment", "code": "not_found"},
            "not_found",
        ),
    ],
)
def test_refusals_are_not_retried(status: int, body: dict, code: str) -> None:
    fake = FakeTransport([response(status, body)])
    with pytest.raises(ConversionRefused) as raised:
        client(fake).report(CLICK)
    assert raised.value.status == status and raised.value.code == code
    assert len(fake.requests) == 1


def test_retries_network_429_500_503_then_succeeds() -> None:
    fake = FakeTransport(
        [
            TransportError("reset"),
            response(429),
            response(500, {"code": "internal"}),
            response(503, "", {"Retry-After": "1"}),
            response(202, {"status": "duplicate"}),
        ]
    )
    clock = FakeClock()
    assert client(fake, clock).report(CLICK) == "duplicate"
    assert clock.sleeps == [1, 2, 4, 8]


def test_gives_up_after_five_attempts() -> None:
    clock = FakeClock()
    fake = FakeTransport([response(503)] * 5)
    with pytest.raises(ConversionNotDelivered):
        client(fake, clock).report(CLICK)
    assert len(fake.requests) == 5 and len(clock.sleeps) == 4


def test_retry_after_longer_than_backoff_wins() -> None:
    clock = FakeClock()
    fake = FakeTransport([response(429, "", {"Retry-After": "30"}), response(202, {"status": "pending"})])
    assert client(fake, clock).report(CLICK) == "pending"
    assert clock.sleeps == [30]


def test_report_honours_retry_after_date() -> None:
    clock = FakeClock()
    retry_at = formatdate(clock() + 10, usegmt=True)
    fake = FakeTransport([response(429, "", {"Retry-After": retry_at}), response(202, {"status": "pending"})])
    assert client(fake, clock).report(CLICK) == "pending"
    assert clock.sleeps == [10.0]


def test_invalid_click_id_is_not_sent() -> None:
    fake = FakeTransport()
    with pytest.raises(ValueError):
        client(fake).report("not-a-click")
    assert fake.requests == []


def test_from_env() -> None:
    assert (
        ConversionsClient.from_env({"CRAWLCLICK_CONVERSION_KEY": "cck_x"}).base_url
        == "https://api.crawlclick.com"
    )
    assert "cck_x" not in repr(ConversionsClient(conversion_key="cck_x"))
    with pytest.raises(RuntimeError):
        ConversionsClient.from_env({})
