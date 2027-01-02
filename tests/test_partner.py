from __future__ import annotations

import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from crawlclick import TransportError
from crawlclick._b64 import b64url_decode, b64url_encode
from crawlclick.partner import (
    Fill,
    PartnerClient,
    generate_receipt_key,
    is_valid_key_id,
    load_receipt_key,
    public_key_of,
    receipt_message,
    render,
    sign_receipt,
    verify_receipt,
)

from .conftest import FakeClock, FakeTransport, response

# The published test vector (docs: partners/receipts, "Is there a test vector?").
ZERO_SEED = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
ZERO_PUBLIC = "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik"
VECTOR_ID = "ccx1.test-vector-claims.test-vector-tag"
VECTOR_SIG = "E2zAaiduYv_g3SUEJo_YIzHCI5qB9KRyr4-ayEgUSQ5f6408mX9oat3g0kvCu64dxYWwsfocnwZMe59tgOObBQ"

BASE = "https://decide.test"
FILL = {
    "filled": True,
    "decision_id": "ccx1.abc.def",
    "expires_at": 1_800_000_900,
    "sponsored": True,
    "disclosure": {
        "format": "inline_prefix",
        "label": "Sponsored",
        "passage": "Sponsored: Acme CRM sets up in 5 minutes for two-person teams.",
        "advertiser": "acme.example",
    },
    "campaign_id": "acme",
    "creative_id": "acme-1",
    "landing_url": "https://acme.example/crm",
    "price_micros": 2400,
    "marker": "acme-crm",
}


def client(
    transport: FakeTransport, clock: FakeClock | None = None, log: list | None = None
) -> PartnerClient:
    clock = clock or FakeClock()
    return PartnerClient(
        base_url=BASE + "/",
        partner_key="ccp_test",
        receipt_key=ZERO_SEED,
        receipt_key_id="rk1",
        transport=transport,
        clock=clock,
        sleep=clock.sleep,
        serve_log=(log.append if log is not None else None),
    )


# -- receipts ----------------------------------------------------------------------------------


def test_published_test_vector() -> None:
    assert public_key_of(ZERO_SEED) == ZERO_PUBLIC
    assert sign_receipt(VECTOR_ID, ZERO_SEED) == VECTOR_SIG


def test_verify_receipt_accepts_the_published_test_vector() -> None:
    assert verify_receipt(ZERO_PUBLIC, VECTOR_ID, VECTOR_SIG) is True


def test_verify_receipt_rejects_a_different_decision_id() -> None:
    assert verify_receipt(ZERO_PUBLIC, VECTOR_ID + "x", VECTOR_SIG) is False


def test_verify_receipt_rejects_padded_public_key() -> None:
    assert verify_receipt(ZERO_PUBLIC + "=", VECTOR_ID, VECTOR_SIG) is False


def test_verify_receipt_rejects_a_63_byte_signature() -> None:
    short_signature = b64url_encode(b"\x00" * 63)
    assert verify_receipt(ZERO_PUBLIC, VECTOR_ID, short_signature) is False


def test_verify_receipt_rejects_malformed_keys_and_signatures() -> None:
    assert verify_receipt("not-a-key", VECTOR_ID, VECTOR_SIG) is False
    assert verify_receipt(ZERO_PUBLIC, VECTOR_ID, "not-a-signature") is False


def test_receipt_message_is_the_documented_34_bytes() -> None:
    message = receipt_message("ccx1.abc.def")
    assert len(message) == 34
    assert message.hex(" ") == (
        "63 72 61 77 6c 63 6c 69 63 6b 2d 72 65 63 65 69 70 74 2d 76 31 0a "
        "63 63 78 31 2e 61 62 63 2e 64 65 66"
    )


@pytest.mark.parametrize("seed", ["", "AAAA", ZERO_SEED + "AAAA"])
def test_receipt_key_must_be_a_32_byte_seed(seed: str) -> None:
    with pytest.raises(ValueError):
        load_receipt_key(seed)


def test_generated_key_round_trips() -> None:
    pair = generate_receipt_key()
    assert len(pair.public_key) == 43 and "=" not in pair.public_key
    assert public_key_of(pair.seed) == pair.public_key
    public = Ed25519PublicKey.from_public_bytes(b64url_decode(pair.public_key))
    public.verify(b64url_decode(sign_receipt("ccx1.x", pair.seed)), receipt_message("ccx1.x"))
    assert pair.seed not in repr(pair)


# -- decide ------------------------------------------------------------------------------------


def test_decide_returns_a_fill_and_sends_the_documented_request() -> None:
    fake = FakeTransport([response(200, FILL)])
    fill = client(fake).decide(query="best crm", topics=["crm"])
    assert isinstance(fill, Fill)
    assert fill.decision_id == "ccx1.abc.def"
    assert fill.price_micros == 2400 and isinstance(fill.price_micros, int)
    assert fill.disclosure.advertiser == "acme.example"
    (request,) = fake.requests
    assert request.method == "POST"
    assert request.url == BASE + "/v1/decide"
    assert request.headers["Authorization"] == "Bearer ccp_test"
    assert request.headers["Content-Type"] == "application/json"
    assert request.timeout == pytest.approx(0.4)
    assert json.loads(request.body or b"") == {"query": "best crm", "topics": ["crm"], "safe": True}


@pytest.mark.parametrize("body", [{"filled": False}, {"filled": False, "reason": "daily_fill_cap"}])
def test_no_fill_is_none(body: dict) -> None:
    assert client(FakeTransport([response(200, body)])).decide(query="q") is None


@pytest.mark.parametrize("status", [400, 401, 429, 500, 503])
def test_decide_never_retries_and_never_raises(status: int) -> None:
    fake, log = FakeTransport([response(status, {"error": "x", "code": "y"})]), []
    assert client(fake, log=log).decide(query="q") is None
    assert len(fake.requests) == 1
    assert log[0]["event"] == "decide_failed" and log[0]["status"] == status


def test_decide_transport_failure_is_no_placement() -> None:
    log: list = []
    assert client(FakeTransport([TransportError("timed out")]), log=log).decide() is None
    assert log[0]["event"] == "decide_failed"


@pytest.mark.parametrize("body", ["not json", "[]", json.dumps({"filled": True})])
def test_malformed_fill_is_no_placement(body: str) -> None:
    assert client(FakeTransport([response(200, body)]), log=[]).decide() is None


def test_render_puts_the_passage_unchanged_under_the_answer() -> None:
    fill = Fill.from_json(FILL)
    assert render("Answer.", None) == "Answer."
    assert render("Answer.", fill) == "Answer.\n\n" + FILL["disclosure"]["passage"]


# -- confirm -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "body", "outcome"),
    [
        (202, {"recorded": True, "event_id": "dec:1"}, "recorded"),
        (200, {"recorded": False, "duplicate": True}, "duplicate"),
        (202, {"recorded": False, "code": "budget_exhausted"}, "budget_exhausted"),
        (410, {"error": "expired", "code": "decision_expired"}, "expired"),
        (400, {"error": "x", "code": "invalid_decision"}, "refused"),
        (401, {"error": "x", "code": "bad_receipt_signature"}, "refused"),
        (403, {"error": "x", "code": "not_your_decision"}, "refused"),
        (202, "not json", "refused"),
    ],
)
def test_confirm_final_outcomes_take_one_attempt(status: int, body: object, outcome: str) -> None:
    fake, clock = FakeTransport([response(status, body)]), FakeClock()
    assert client(fake, clock).confirm(Fill.from_json(FILL)) == outcome
    assert len(fake.requests) == 1 and clock.sleeps == []


def test_confirm_sends_a_signed_receipt() -> None:
    fake = FakeTransport([response(202, {"recorded": True})])
    client(fake).confirm(Fill.from_json(FILL))
    (request,) = fake.requests
    assert request.url == BASE + "/v1/decide/receipts"
    assert request.timeout == 5.0
    body = json.loads(request.body or b"")
    assert body["decision_id"] == "ccx1.abc.def" and body["key_id"] == "rk1"
    public = Ed25519PublicKey.from_public_bytes(b64url_decode(ZERO_PUBLIC))
    public.verify(b64url_decode(body["signature"]), receipt_message("ccx1.abc.def"))


def test_confirm_retries_503_429_and_transport_with_backoff() -> None:
    fake = FakeTransport(
        [
            response(503),
            TransportError("reset"),
            response(429, headers={"Retry-After": "7"}),
            response(503),
            response(202, {"recorded": True}),
        ]
    )
    clock, log = FakeClock(), []
    assert client(fake, clock, log).confirm(Fill.from_json(FILL)) == "recorded"
    assert clock.sleeps == [1.0, 2.0, 7.0, 8.0]  # doubling from 1 s, Retry-After wins when longer
    attempts = [e for e in log if e["event"] == "receipt_attempt"]
    assert [e["status"] for e in attempts] == [503, 0, 429, 503, 202]
    assert log[-1] == {"event": "receipt_outcome", "decision_id": "ccx1.abc.def", "outcome": "recorded"}


def test_confirm_gives_up_30_seconds_before_expiry() -> None:
    clock = FakeClock(now=1_800_000_000)
    fill = Fill.from_json({**FILL, "expires_at": 1_800_000_000 + 33})
    fake = FakeTransport([response(503)] * 5)
    # 1 s, then 2 s would end at +3 = expires_at - 30: allowed; then 4 s would pass the margin.
    assert client(fake, clock).confirm(fill) == "gave_up"
    assert clock.sleeps == [1.0, 2.0]
    assert len(fake.requests) == 3


def test_confirm_backoff_caps_at_60_seconds() -> None:
    clock = FakeClock(now=0)
    fake = FakeTransport([response(503)] * 9 + [response(202, {"recorded": True})])
    client(fake, clock).confirm_decision("ccx1.a", expires_at=10_000)
    assert clock.sleeps == [1, 2, 4, 8, 16, 32, 60, 60, 60]


# -- configuration -----------------------------------------------------------------------------


@pytest.mark.parametrize("key_id", ["key-2026.01_a", "a", "a" * 64, "._-"])
def test_valid_receipt_key_ids(key_id: str) -> None:
    assert is_valid_key_id(key_id)
    c = PartnerClient(
        base_url=BASE,
        partner_key="ccp_test",
        receipt_key=ZERO_SEED,
        receipt_key_id=key_id,
        transport=FakeTransport(),
    )
    assert c.receipt_key_id == key_id


@pytest.mark.parametrize("key_id", ["", " ", "has space", "a/b", "a" * 65, "é", "key\nextra"])
def test_invalid_receipt_key_ids_fail_at_construction(key_id: str) -> None:
    assert not is_valid_key_id(key_id)
    with pytest.raises(ValueError) as exc_info:
        PartnerClient(
            base_url=BASE,
            partner_key="ccp_test",
            receipt_key=ZERO_SEED,
            receipt_key_id=key_id,
            transport=FakeTransport(),
        )
    assert str(exc_info.value) == "receipt_key_id must be 1-64 of A-Z a-z 0-9 . _ -"


@pytest.mark.parametrize("key_id", [" key", "key ", "key\n"])
def test_key_id_helper_requires_an_exact_match(key_id: str) -> None:
    assert not is_valid_key_id(key_id)


def test_receipt_key_id_preserves_constructor_whitespace_normalization() -> None:
    c = PartnerClient(
        base_url=BASE,
        partner_key="ccp_test",
        receipt_key=ZERO_SEED,
        receipt_key_id=" key-2026.01_a ",
        transport=FakeTransport(),
    )
    assert c.receipt_key_id == "key-2026.01_a"


def test_from_env_rejects_malformed_receipt_key_id() -> None:
    env = {
        "CRAWLCLICK_DECISION_URL": BASE,
        "CRAWLCLICK_PARTNER_KEY": "ccp_test",
        "CRAWLCLICK_RECEIPT_KEY": ZERO_SEED,
        "CRAWLCLICK_RECEIPT_KEY_ID": "a/b",
    }
    with pytest.raises(ValueError, match="receipt_key_id must be"):
        PartnerClient.from_env(env, transport=FakeTransport())


def test_from_env_reads_the_four_documented_variables() -> None:
    env = {
        "CRAWLCLICK_DECISION_URL": BASE + "/",
        "CRAWLCLICK_PARTNER_KEY": "ccp_test",
        "CRAWLCLICK_RECEIPT_KEY": ZERO_SEED,
        "CRAWLCLICK_RECEIPT_KEY_ID": "rk1",
    }
    c = PartnerClient.from_env(env, transport=FakeTransport())
    assert c.base_url == BASE and c.receipt_key_id == "rk1"
    assert "ccp_test" not in repr(c) and ZERO_SEED not in repr(c)
    with pytest.raises(RuntimeError, match="CRAWLCLICK_PARTNER_KEY"):
        PartnerClient.from_env({**env, "CRAWLCLICK_PARTNER_KEY": " "})
